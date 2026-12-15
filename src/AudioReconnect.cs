using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
namespace X5Compat {
    internal static partial class AudioProbe {
        [ComImport, Guid("2A07407E-6497-4A18-9787-32F79BD0D98F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface Topology {
            [PreserveSig] int GetConnectorCount(out uint count);
            [PreserveSig] int GetConnector(uint index,out Connector connector);
        }
        [ComImport, Guid("9C2C4058-23F5-41DE-877A-DF3AF236A09E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface Connector {
            [PreserveSig] int GetConnectorType(out int type);
            [PreserveSig] int GetDataFlow(out int flow);
            [PreserveSig] int ConnectTo(Connector other);
            [PreserveSig] int Disconnect();
            [PreserveSig] int IsConnected(out int connected);
            [PreserveSig] int GetConnectedTo(out Connector other);
            [PreserveSig] int GetConnectorIdConnectedTo(out IntPtr id);
            [PreserveSig] int GetDeviceIdConnectedTo(out IntPtr id);
        }
        [ComImport, Guid("28F54685-06FD-11D2-B27A-00A0C9223196"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface KsControl {
            [PreserveSig] int KsProperty(ref KsProperty property,uint size,IntPtr data,uint length,out uint returned);
        }
        [StructLayout(LayoutKind.Sequential)] internal struct KsProperty { public Guid Set; public uint Id,Flags; }
        static readonly Guid BtAudio=new Guid("7FA06C40-B8F6-4C7E-8556-E8C33A12E54D");
        static object Activate(Endpoint ep,Type type) {
            Guid iid=type.GUID; IntPtr p=IntPtr.Zero;
            try { Check(ep.Activate(ref iid,23,IntPtr.Zero,out p)); if(p==IntPtr.Zero)throw new InvalidOperationException("Boş COM arayüzü"); return Marshal.GetObjectForIUnknown(p); }
            finally { if(p!=IntPtr.Zero)Marshal.Release(p); }
        }
        static string AdapterId(Endpoint ep) {
            Topology t=null; Connector c=null; IntPtr id=IntPtr.Zero;
            try { t=(Topology)Activate(ep,typeof(Topology)); uint n; Check(t.GetConnectorCount(out n)); if(n!=1)throw new InvalidOperationException("Tekil topoloji yok"); Check(t.GetConnector(0,out c)); Check(c.GetDeviceIdConnectedTo(out id)); string s=Marshal.PtrToStringUni(id); if(String.IsNullOrEmpty(s)||s.Length>4096)throw new InvalidOperationException("Filtre kimliği yok"); return s; }
            finally { if(id!=IntPtr.Zero)Marshal.FreeCoTaskMem(id); Release(c); Release(t); }
        }
        internal static bool BluetoothFilter(string id) {
            if(String.IsNullOrEmpty(id))return false;
            return id.StartsWith(@"\\?\BTHENUM#",StringComparison.OrdinalIgnoreCase)||id.StartsWith(@"\\?\BTHHFENUM#",StringComparison.OrdinalIgnoreCase);
        }
        sealed class Candidate { internal string Id, EndpointId; internal uint State; }
        static Candidate Find(Enumerator e,Guid target) { return Find(e,target,0); }
        static Candidate Find(Enumerator e,Guid target,int flow) {
            Collection c=null; var matches=new List<Candidate>();
            try { Check(e.EnumAudioEndpoints(flow,15,out c)); uint n; Check(c.GetCount(out n)); if(n>4096)throw new InvalidOperationException("Uç nokta sınırı");
                for(uint i=0;i<n;i++) { Endpoint ep=null,adapter=null;
                    try { Check(c.Item(i,out ep)); if(ReadContainer(ep)!=target)continue; uint state; Check(ep.GetState(out state));
                        if(state!=1 && state!=8)throw new InvalidOperationException("Hedef devre dışı veya yok");
                        string id=AdapterId(ep); if(!BluetoothFilter(id))throw new InvalidOperationException("Bluetooth filtre kimliği yok");
                        Check(e.GetDevice(id,out adapter)); if(ReadContainer(adapter)!=target)throw new InvalidOperationException("Filtre container eşleşmesi yok");
                        matches.Add(new Candidate { Id=id, EndpointId=EndpointId(ep), State=state });
                    } finally { Release(adapter); Release(ep); }
                }
            } finally { Release(c); }
            if(matches.Count!=1)throw new InvalidOperationException("Tekil hedef oynatma filtresi yok: "+matches.Count);
            return matches[0];
        }
        static Enumerator OpenEnumerator() { return (Enumerator)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("BCDE0395-E52F-467C-8E3D-C4579291692E"))); }
        static bool Same(Candidate a,Candidate b) { return String.Equals(a.Id,b.Id,StringComparison.Ordinal)&&String.Equals(a.EndpointId,b.EndpointId,StringComparison.Ordinal); }
        static bool Supports(KsControl ks) {
            var prop=new KsProperty { Set=BtAudio, Id=0, Flags=0x200 }; uint returned; IntPtr p=Marshal.AllocHGlobal(4);
            try { Marshal.WriteInt32(p,0); int hr=ks.KsProperty(ref prop,24,p,4,out returned); return hr==0&&returned==4&&(Marshal.ReadInt32(p)&1)!=0; }
            finally { Marshal.FreeHGlobal(p); }
        }
        internal static string Reconnect(Native.Device d) { return Reconnect(d,false); }
        internal static string Reconnect(Native.Device d,bool automatic) {
            if(Journal.Exists(d.Address))return "BLOCKED: Önceki işlem belirsiz; yeniden istek yok.";
            d=Native.Refresh(d); if(d.Authenticated==0)return "BLOCKED: Eşleşme yok.";
            if(automatic&&d.Connected!=0)return "AUTO_SKIP: Bluetooth zaten bağlı; yeni istek yok.";
            Guid target=TargetContainer(d.Address); Enumerator e=null; Endpoint adapter=null; KsControl ks=null;
            try { e=OpenEnumerator(); Candidate c=Find(e,target);
                if(c.State==1)return "ACTIVE_ENDPOINT_OBSERVED: Yeni bağlantı isteği gönderilmedi; gerçek ses NOT_RUN.";
                Check(e.GetDevice(c.Id,out adapter)); if(ReadContainer(adapter)!=target)throw new InvalidOperationException("Filtre kimliği değişti");
                ks=(KsControl)Activate(adapter,typeof(KsControl)); if(!Supports(ks))return "BLOCKED: KS GET desteği doğrulanmadı.";
                d=Native.Refresh(d); Candidate fresh=Find(e,target);
                if(d.Authenticated==0||(automatic&&d.Connected!=0)||TargetContainer(d.Address)!=target||!Same(c,fresh)||fresh.State!=8||ReadContainer(adapter)!=target||!String.Equals(EndpointId(adapter),c.Id,StringComparison.Ordinal))return "BLOCKED: Kimlik/durum değişti.";
                Journal.Create(d.Address,"X5V04|RECONNECT|"+target.ToString("D"));
                d=Native.Refresh(d); Candidate fenced=Find(e,target);
                if(d.Authenticated==0||(automatic&&d.Connected!=0)||TargetContainer(d.Address)!=target||!Same(c,fenced)||fenced.State!=8||ReadContainer(adapter)!=target||!String.Equals(EndpointId(adapter),c.Id,StringComparison.Ordinal))return "PENDING: İşlem kaydından sonra kimlik/durum değişti; istek gönderilmedi.";
                Journal.Note(d.Address,"KS_REQUEST_INTENT");
                var prop=new KsProperty { Set=BtAudio, Id=0, Flags=1 }; uint returned;
                int hr=ks.KsProperty(ref prop,24,IntPtr.Zero,0,out returned);
                Journal.Note(d.Address,"KS_RETURN_"+hr.ToString("X8"));
                if(hr!=0)return "REQUEST_UNCERTAIN: HRESULT=0x"+hr.ToString("X8")+"; PENDING korunuyor.";
                for(int i=0;i<5;i++) { Thread.Sleep(1000); d=Native.Refresh(d); if(d.Authenticated==0||TargetContainer(d.Address)!=target)break;
                    Candidate observed=Find(e,target); if(!Same(c,observed))break;
                    if(d.Connected!=0&&observed.State==1) { Journal.Complete(d.Address); return "ACTIVE_ENDPOINT_AND_BT_OBSERVED: Ses akışı NOT_RUN."; }
                }
                return "REQUEST_ACCEPTED_NOT_VERIFIED: PENDING korunuyor; otomatik tekrar yok.";
            } finally { Release(ks); Release(adapter); Release(e); }
        }
        internal static string Reconcile(Native.Device d,Guid expected) {
            d=Native.Refresh(d); if(d.Authenticated==0||d.Connected==0||TargetContainer(d.Address)!=expected)return "PENDING: Kimlik/bağlantı doğrulanmadı.";
            Enumerator e=null;
            try { e=OpenEnumerator(); Candidate c=Find(e,expected); if(c.State!=1)return "PENDING: Aktif uç nokta yok.";
                // A later observation cannot prove that the previous request has completed or caused the state.
                return "ACTIVE_ENDPOINT_OBSERVED: Önceki isteğin tamamlandığı/aidiyeti kanıtlanamadı; PENDING korunuyor.";
            } finally { Release(e); }
        }
    }
}
