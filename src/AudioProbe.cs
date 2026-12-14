using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace X5Compat {
    internal static partial class AudioProbe {
        [StructLayout(LayoutKind.Sequential)] internal struct Key { public Guid Format; public uint Id; }
        static Key ContainerKey { get { return new Key { Format=new Guid("8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c"), Id=2 }; } }
        [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint CM_Get_Device_ID_List_SizeW(out uint length,string filter,uint flags);
        [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint CM_Get_Device_ID_ListW(string filter,IntPtr buffer,uint length,uint flags);
        [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint CM_Locate_DevNodeW(out uint dev,string id,uint flags);
        [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)] static extern uint CM_Get_DevNode_PropertyW(uint dev,ref Key key,out uint type,byte[] buffer,ref uint length,uint flags);
        [DllImport("ole32.dll", ExactSpelling=true)] static extern int PropVariantClear(IntPtr value);
        [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface Enumerator {
            [PreserveSig] int EnumAudioEndpoints(int flow,uint mask,out Collection collection);
            [PreserveSig] int GetDefaultAudioEndpoint(int flow,int role,out Endpoint endpoint);
            [PreserveSig] int GetDevice([MarshalAs(UnmanagedType.LPWStr)] string id,out Endpoint endpoint);
            [PreserveSig] int RegisterEndpointNotificationCallback(IntPtr callback);
            [PreserveSig] int UnregisterEndpointNotificationCallback(IntPtr callback);
        }
        [ComImport, Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface Collection {
            [PreserveSig] int GetCount(out uint count);
            [PreserveSig] int Item(uint index,out Endpoint endpoint);
        }
        [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface Endpoint {
            [PreserveSig] int Activate(ref Guid iid,uint context,IntPtr activation,out IntPtr result);
            [PreserveSig] int OpenPropertyStore(uint mode,out Store store);
            [PreserveSig] int GetId(out IntPtr id);
            [PreserveSig] int GetState(out uint state);
        }
        [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface Store {
            [PreserveSig] int GetCount(out uint count);
            [PreserveSig] int GetAt(uint index,out Key key);
            [PreserveSig] int GetValue(ref Key key,IntPtr value);
            [PreserveSig] int SetValue(ref Key key,IntPtr value);
            [PreserveSig] int Commit();
        }
        static void Release(object o) { if(o!=null && Marshal.IsComObject(o))Marshal.ReleaseComObject(o); }
        static void Check(int hr) { if(hr<0)Marshal.ThrowExceptionForHR(hr); }
        internal static Guid TargetContainer(ulong address) {
            if(address==0 || address>0xffffffffffffUL)throw new InvalidOperationException("Adres geçersiz.");
            const uint flags=0x100; // CM_GETIDLIST_FILTER_PRESENT, no filter
            string prefix="BTHENUM\\DEV_"+address.ToString("X12")+"\\";
            uint length; uint rc=CM_Get_Device_ID_List_SizeW(out length,null,flags);
            if(rc!=0 || length<2 || length>1000000)throw new InvalidOperationException("PnP liste boyutu: "+rc);
            IntPtr p=Marshal.AllocHGlobal(checked((int)length*2));
            try {
                rc=CM_Get_Device_ID_ListW(null,p,length,flags); if(rc!=0)throw new InvalidOperationException("PnP listesi: "+rc);
                string list=Marshal.PtrToStringUni(p,(int)length); var ids=new HashSet<Guid>(); int matched=0;
                foreach(string id in list.Split('\0')) {
                    if(!id.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))continue;
                    matched++; uint dev,type,n=16; byte[] bytes=new byte[16]; var key=ContainerKey;
                    if(CM_Locate_DevNodeW(out dev,id,0)!=0 || CM_Get_DevNode_PropertyW(dev,ref key,out type,bytes,ref n,0)!=0 || type!=13 || n!=16)throw new InvalidOperationException("X5 PnP container okunamadı.");
                    var g=new Guid(bytes); if(g==Guid.Empty || g==new Guid("00000000-0000-0000-ffff-ffffffffffff"))throw new InvalidOperationException("Genel sistem container kimliği."); ids.Add(g);
                }
                if(matched==0 || ids.Count!=1)throw new InvalidOperationException("Tekil X5 container kanıtı yok.");
                foreach(Guid g in ids)return g; throw new InvalidOperationException();
            } finally { Marshal.FreeHGlobal(p); }
        }
        static Guid ReadContainer(Endpoint ep) {
            Store s=null; IntPtr p=IntPtr.Zero;
            try { Check(ep.OpenPropertyStore(0,out s)); p=Marshal.AllocHGlobal(32); for(int i=0;i<32;i++)Marshal.WriteByte(p,i,0); var key=ContainerKey;
                Check(s.GetValue(ref key,p)); if(Marshal.ReadInt16(p)!=72)return Guid.Empty; IntPtr g=Marshal.ReadIntPtr(p,8); return g==IntPtr.Zero?Guid.Empty:(Guid)Marshal.PtrToStructure(g,typeof(Guid));
            }finally{ if(p!=IntPtr.Zero){PropVariantClear(p);Marshal.FreeHGlobal(p);} Release(s); }
        }
        internal static string Report(ulong address) {
            Enumerator e=null; var sb=new StringBuilder();
            try {
                Guid target=TargetContainer(address); e=(Enumerator)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("BCDE0395-E52F-467C-8E3D-C4579291692E")));
                for(int flow=0;flow<2;flow++) {
                    Collection c=null; int matches=0,active=0,unclassified=0;
                    try { Check(e.EnumAudioEndpoints(flow,15,out c)); uint count; Check(c.GetCount(out count)); if(count>4096)throw new InvalidOperationException("Uç nokta sayısı sınırı.");
                        for(uint i=0;i<count;i++){ Endpoint ep=null; try { Check(c.Item(i,out ep)); Guid g=ReadContainer(ep); if(g==Guid.Empty){unclassified++;continue;} if(g!=target)continue; uint state; Check(ep.GetState(out state)); matches++; if(state==1)active++; sb.AppendLine((flow==0?"Çıkış":"Giriş")+" X5 container eşleşmesi; state=0x"+state.ToString("X")); }
                            catch(Exception){unclassified++;} finally{Release(ep);} }
                        sb.AppendLine((flow==0?"Oynatma":"Mikrofon")+": eşleşen="+matches+", aktif="+active+", sınıflandırılamayan="+unclassified+". Gerçek ses testi NOT_RUN.");
                    } finally { Release(c); }
                }
            } catch(Exception ex){sb.AppendLine("Uç nokta analizi UNKNOWN: "+ex.GetType().Name+" | "+ex.Message);} finally{Release(e);}
            return sb.ToString();
        }
    }
}
