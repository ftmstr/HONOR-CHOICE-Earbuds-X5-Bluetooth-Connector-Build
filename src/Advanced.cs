using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
namespace X5Compat {
    internal static partial class Native {
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] internal struct RadioInfo {
            public uint Size; public ulong Address;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=248)] public string Name;
            public uint Class; public ushort LmpSubversion, Manufacturer;
        }
        [DllImport(Bt, ExactSpelling=true)] static extern uint BluetoothGetRadioInfo(IntPtr radio, ref RadioInfo info);
        internal static string RadioReport() {
            var s=new RadioSearch { Size=(uint)Marshal.SizeOf(typeof(RadioSearch)) }; IntPtr radio;
            IntPtr h=BluetoothFindFirstRadio(ref s,out radio); if(h==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            var text=new StringBuilder(); int count=0;
            try { while(true) {
                if(radio!=IntPtr.Zero) { try { count++; var info=new RadioInfo { Size=(uint)Marshal.SizeOf(typeof(RadioInfo)), Name="" }; uint code=BluetoothGetRadioInfo(radio,ref info);
                    text.AppendLine(code==0?"Radyo #"+count+": "+info.Name+" | manufacturer="+info.Manufacturer+" | LMP subversion="+info.LmpSubversion+" | class=0x"+info.Class.ToString("X6"):"Radyo #"+count+": "+Code(code));
                } finally { CloseHandle(radio); } }
                if(!BluetoothFindNextRadio(h,out radio)) { int error=Marshal.GetLastWin32Error(); if(error!=259) throw new Win32Exception(error); break; }
            }} finally { BluetoothFindRadioClose(h); }
            return "Yerel Bluetooth radyo sayısı: "+count+"\r\n"+text.ToString();
        }
        internal static uint EnableVerified(Device d, Guid g, Guid expectedContainer) {
            if(g!=Stereo && g!=HandsFree) throw new InvalidOperationException("Profil izin listesi dışında.");
            return WithRadio<uint>(d,(r,fresh)=>{
                if(fresh.Authenticated==0) throw new InvalidOperationException("Eşleşme kayboldu.");
                if(ReadServices(r,fresh).Contains(g)) return 0;
                if(Sdp.Query(fresh.Address,g).State!=Evidence.Present) throw new InvalidOperationException("Canlı SDP doğrulaması yok; değişiklik engellendi.");
                // Refresh identity and pairing after the potentially slow SDP operation.
                Device current=Device.New(); current.Address=fresh.Address;
                if(BluetoothGetDeviceInfo(r,ref current)!=0 || current.Address!=fresh.Address || !Match(current.Name) || current.Authenticated==0) throw new InvalidOperationException("Hedef değişti.");
                if(AudioProbe.TargetContainer(current.Address)!=expectedContainer)throw new InvalidOperationException("Container değişti.");
                if(ReadServices(r,current).Contains(g)) return 0;
                return BluetoothSetServiceState(r,ref current,ref g,1);
            });
        }
    }
    internal enum Evidence { Unknown, Absent, Present }
    internal sealed class SdpResult {
        internal Evidence State; internal string Detail;
        internal SdpResult(Evidence state,string detail) { State=state; Detail=detail; }
    }
    internal static class Sdp {
        const uint Flush=0x1000, ReturnBlob=0x0200, NsBth=16;
        [StructLayout(LayoutKind.Sequential)] internal struct QuerySet {
            public uint Size; public IntPtr Name, ServiceClass, Version, Comment; public uint Namespace;
            public IntPtr Provider, Context; public uint ProtocolCount; public IntPtr Protocols, QueryString;
            public uint AddressCount; public IntPtr Addresses; public uint OutputFlags; public IntPtr Blob;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct Blob { public uint Size; public IntPtr Data; }
        [StructLayout(LayoutKind.Sequential, Pack=1)] internal struct SockaddrBth { public ushort Family; public ulong Address; public Guid Service; public uint Port; }
        [DllImport("ws2_32.dll", ExactSpelling=true)] static extern int WSAStartup(ushort version, IntPtr data);
        [DllImport("ws2_32.dll", ExactSpelling=true)] static extern int WSACleanup();
        [DllImport("ws2_32.dll", ExactSpelling=true)] static extern int WSAGetLastError();
        [DllImport("ws2_32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern int WSAAddressToStringW(ref SockaddrBth address,uint length,IntPtr protocol,StringBuilder output,ref uint outputLength);
        [DllImport("ws2_32.dll", ExactSpelling=true)] static extern int WSALookupServiceBeginW(ref QuerySet query,uint flags,out IntPtr handle);
        [DllImport("ws2_32.dll", ExactSpelling=true)] static extern int WSALookupServiceNextW(IntPtr handle,uint flags,ref uint length,IntPtr results);
        [DllImport("ws2_32.dll", ExactSpelling=true)] static extern int WSALookupServiceEnd(IntPtr handle);
        static SdpResult Error(string stage,int code) { return new SdpResult(Evidence.Unknown,stage+" WSA="+code); }
        static bool Inside(IntPtr start,uint size,IntPtr p,uint length) {
            ulong a=unchecked((ulong)start.ToInt64()), b=unchecked((ulong)p.ToInt64());
            return p!=IntPtr.Zero && b>=a && b-a<=size && length<=size-(b-a);
        }
        internal static Evidence Complete(int records,int matches,int unknown) {
            if(records<0 || matches<0 || unknown<0 || records>=64 || matches+unknown!=records)return Evidence.Unknown;
            return matches>0 && unknown==0?Evidence.Present:records==0?Evidence.Absent:Evidence.Unknown;
        }
        internal static SdpResult Query(ulong address,Guid service) {
            if(address==0 || address>0xffffffffffffUL) return new SdpResult(Evidence.Unknown,"Geçersiz adres");
            IntPtr data=IntPtr.Zero, guid=IntPtr.Zero, context=IntPtr.Zero, handle=IntPtr.Zero; bool started=false, lookup=false;
            try {
                data=Marshal.AllocHGlobal(512); int startup=WSAStartup(0x0202,data); if(startup!=0)return Error("WSAStartup",startup); started=true;
                var sa=new SockaddrBth { Family=32, Address=address }; var sb=new StringBuilder(128); uint chars=128;
                if(WSAAddressToStringW(ref sa,(uint)Marshal.SizeOf(typeof(SockaddrBth)),IntPtr.Zero,sb,ref chars)!=0)return Error("WSAAddressToString",WSAGetLastError());
                guid=Marshal.AllocHGlobal(16); Marshal.StructureToPtr(service,guid,false); context=Marshal.StringToHGlobalUni(sb.ToString());
                var q=new QuerySet { Size=(uint)Marshal.SizeOf(typeof(QuerySet)), Namespace=NsBth, ServiceClass=guid, Context=context };
                if(WSALookupServiceBeginW(ref q,Flush,out handle)!=0) { int e=WSAGetLastError(); return Error("SDP begin",e); } lookup=true;
                uint capacity=4096; int records=0, matches=0, unknown=0, growth=0; for(int attempt=0;attempt<128;attempt++) {
                    IntPtr buf=Marshal.AllocHGlobal((int)capacity);
                    try {
                        for(int i=0;i<(int)capacity;i++) Marshal.WriteByte(buf,i,0); Marshal.WriteInt32(buf,(int)q.Size);
                        uint length=capacity; int rc=WSALookupServiceNextW(handle,ReturnBlob,ref length,buf);
                        if(rc!=0) { int e=WSAGetLastError(); if(e==10102 || e==10110)return new SdpResult(Complete(records,matches,unknown),"SDP tamamlandı: kayıt="+records+", eşleşme="+matches+", doğrulanamayan="+unknown);
                            if(e==10014 && length>capacity && length<=262144 && ++growth<=4) { capacity=length; continue; } return Error("SDP next",e); }
                        if(length<q.Size || length>capacity)return new SdpResult(Evidence.Unknown,"Geçersiz sonuç boyutu");
                        var result=(QuerySet)Marshal.PtrToStructure(buf,typeof(QuerySet));
                        if(!Inside(buf,length,result.Blob,(uint)Marshal.SizeOf(typeof(Blob))))return new SdpResult(Evidence.Unknown,"SDP blob sınır dışında");
                        var blob=(Blob)Marshal.PtrToStructure(result.Blob,typeof(Blob));
                        if(blob.Size==0 || !Inside(buf,length,blob.Data,blob.Size))return new SdpResult(Evidence.Unknown,"SDP kayıt verisi eksik");
                        if(blob.Size>262144)return new SdpResult(Evidence.Unknown,"SDP kayıt boyutu sınırı");
                        byte[] record=new byte[(int)blob.Size]; Marshal.Copy(blob.Data,record,0,record.Length);
                        records++; if(SdpRecord.HasServiceClass(record,service))matches++; else unknown++;
                        if(records>=64)return new SdpResult(Evidence.Unknown,"SDP kayıt sınırı; sonuç eksik");
                    } finally { Marshal.FreeHGlobal(buf); }
                } return new SdpResult(Evidence.Unknown,"SDP tampon sınırı");
            } catch(Exception e) { return new SdpResult(Evidence.Unknown,e.GetType().Name); }
            finally { if(lookup)WSALookupServiceEnd(handle); if(context!=IntPtr.Zero)Marshal.FreeHGlobal(context); if(guid!=IntPtr.Zero)Marshal.FreeHGlobal(guid); if(started)WSACleanup(); if(data!=IntPtr.Zero)Marshal.FreeHGlobal(data); }
        }
    }
    internal static class Advanced {
        internal static readonly Guid Avrcp=new Guid("0000110c-0000-1000-8000-00805f9b34fb");
        internal static readonly Guid Headset=new Guid("00001108-0000-1000-8000-00805f9b34fb");
        internal static string Report(Native.Device d) { d=Native.Refresh(d); var sb=new StringBuilder(Native.Inspect(d));
            foreach(Guid g in new[]{Native.Stereo,Native.HandsFree,Headset,Avrcp}) { var r=Sdp.Query(d.Address,g); sb.AppendLine(g+" | "+r.State+" | "+r.Detail); }
            sb.AppendLine(AudioProbe.Report(d.Address)); return sb.ToString(); }
        internal static string Repair(Native.Device d, Guid expectedContainer, out bool complete) {
            complete=false; d=Native.Refresh(d); var sb=new StringBuilder(); if(d.Authenticated==0)return "BLOCKED: Önce Windows eşleştirmesi gerekli.";
            foreach(Guid g in new[]{Native.Stereo,Native.HandsFree}) {
                d=Native.Refresh(d); if(d.Authenticated==0||AudioProbe.TargetContainer(d.Address)!=expectedContainer){sb.AppendLine("BLOCKED: Eşleşme/kimlik kayboldu.");return sb.ToString();}
                var installed=Native.Services(d); var evidence=Sdp.Query(d.Address,g);
                var action=RepairPolicy.Decide(true,d.Authenticated!=0,true,installed.Contains(g),evidence.State);
                sb.AppendLine(g+": "+action+" | "+evidence.Detail);
                if(action!=RepairAction.Enable)continue;
                try { Journal.Note(d.Address,g==Native.Stereo?"A2DP_ENABLE_INTENT":"HFP_ENABLE_INTENT"); uint rc=Native.EnableVerified(d,g,expectedContainer); Journal.Note(d.Address,(g==Native.Stereo?"A2DP_RETURN_":"HFP_RETURN_")+rc.ToString("X8")); sb.AppendLine("API: "+Native.Code(rc));
                    if(rc!=0) { sb.AppendLine("FAILED: Diğer değişiklikler durduruldu."); return sb.ToString(); }
                    bool verified=false; for(int i=0;i<5;i++){ if(Native.Services(d).Contains(g)){verified=true;break;} Thread.Sleep(500); }
                    sb.AppendLine(verified?"Profil kaydı yeniden okundu; ses henüz doğrulanmadı.":"NOT_VERIFIED: Profil kaydı görünmedi."); if(!verified)return sb.ToString();
                }catch(Exception e){sb.AppendLine("STOP: "+e.Message);return sb.ToString();}
            }
            d=Native.Refresh(d); var final=Native.Services(d);
            complete=d.Authenticated!=0&&AudioProbe.TargetContainer(d.Address)==expectedContainer&&final.Contains(Native.Stereo)&&final.Contains(Native.HandsFree);
            sb.AppendLine(AudioProbe.Report(d.Address)); return sb.ToString();
        }
    }
}
