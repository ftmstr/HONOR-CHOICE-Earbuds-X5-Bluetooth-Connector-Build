using System;
using System.Runtime.InteropServices;
namespace X5Compat {
    internal static partial class AudioProbe {
        [ComImport,Guid("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface AudioClient {
            [PreserveSig] int Initialize(int mode,uint flags,long duration,long periodicity,IntPtr format,IntPtr session);
            [PreserveSig] int GetBufferSize(out uint frames);
            [PreserveSig] int GetStreamLatency(out long latency);
            [PreserveSig] int GetCurrentPadding(out uint padding);
            [PreserveSig] int IsFormatSupported(int mode,IntPtr format,out IntPtr closest);
            [PreserveSig] int GetMixFormat(out IntPtr format);
            [PreserveSig] int GetDevicePeriod(out long defaultPeriod,out long minimumPeriod);
            [PreserveSig] int Start();
            [PreserveSig] int Stop();
            [PreserveSig] int Reset();
            [PreserveSig] int SetEventHandle(IntPtr handle);
            [PreserveSig] int GetService(ref Guid iid,out IntPtr result);
        }
        static string EndpointId(Endpoint ep) {
            IntPtr p=IntPtr.Zero;try {Check(ep.GetId(out p));string id=Marshal.PtrToStringUni(p);if(String.IsNullOrEmpty(id)||id.Length>4096)throw new InvalidOperationException("Endpoint ID");return id;}
            finally{if(p!=IntPtr.Zero)Marshal.FreeCoTaskMem(p);}
        }
        internal static bool FormatSane(int channels,uint rate,int bits,int align) { return channels>=1&&channels<=32&&rate>=8000&&rate<=384000&&bits>=8&&bits<=64&&bits%8==0&&align==channels*(bits/8); }
        internal static string Wasapi(Native.Device d) {
            d=Native.Refresh(d);if(d.Authenticated==0||d.Connected==0||Journal.Exists(d.Address))return "BLOCKED: Eşleşme, bağlantı ve temiz işlem durumu gerekli.";
            Guid target=TargetContainer(d.Address);Enumerator e=null;Endpoint ep=null;AudioClient client=null;IntPtr fmt=IntPtr.Zero;
            try {e=OpenEnumerator(); Candidate c=Find(e,target);if(c.State!=1)return "BLOCKED: Aktif çıkış yok.";
                Check(e.GetDevice(c.EndpointId,out ep));uint state;Check(ep.GetState(out state));
                if(state!=1||ReadContainer(ep)!=target||!String.Equals(EndpointId(ep),c.EndpointId,StringComparison.Ordinal)||!String.Equals(AdapterId(ep),c.Id,StringComparison.Ordinal))return "BLOCKED: Çıkış kimliği değişti.";
                client=(AudioClient)Activate(ep,typeof(AudioClient));Check(client.GetMixFormat(out fmt));if(fmt==IntPtr.Zero)throw new InvalidOperationException("Mix format yok");
                int channels=(ushort)Marshal.ReadInt16(fmt,2),bits=(ushort)Marshal.ReadInt16(fmt,14),align=(ushort)Marshal.ReadInt16(fmt,12);uint rate=unchecked((uint)Marshal.ReadInt32(fmt,4));
                if(!FormatSane(channels,rate,bits,align))return "BLOCKED: Mix format sınırı.";
                d=Native.Refresh(d);Candidate fresh=Find(e,target);if(d.Authenticated==0||d.Connected==0||TargetContainer(d.Address)!=target||!Same(c,fresh)||fresh.State!=1||ReadContainer(ep)!=target||Journal.Exists(d.Address))return "BLOCKED: Son kimlik kontrolü.";
                Check(client.Initialize(0,0,1000000,0,fmt,IntPtr.Zero));uint frames;Check(client.GetBufferSize(out frames));if(frames==0)throw new InvalidOperationException("Boş buffer");
                d=Native.Refresh(d);Candidate observed=Find(e,target);if(d.Connected==0||d.Authenticated==0||TargetContainer(d.Address)!=target||!Same(c,observed)||observed.State!=1)return "UNKNOWN: Başlatma sonrası kimlik/durum değişti.";
                return "WASAPI_RENDER_INITIALIZED: "+channels+" kanal, "+rate+" Hz, "+bits+" bit, buffer="+frames+" frame. Start çağrılmadı; ses çalma, mikrofon ve fiziksel doğrulama NOT_RUN.";
            }finally{if(fmt!=IntPtr.Zero)Marshal.FreeCoTaskMem(fmt);Release(client);Release(ep);Release(e);}
        }
    }
}
