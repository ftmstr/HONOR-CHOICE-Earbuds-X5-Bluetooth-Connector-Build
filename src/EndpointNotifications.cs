using System;
using System.Runtime.InteropServices;
using System.Threading;
namespace X5Compat {
 [StructLayout(LayoutKind.Sequential)] public struct NotificationKey { public Guid Format;public uint Id; }
 [ComVisible(true),Guid("7991EEC9-7E89-4D85-8390-6C703CEC60C0"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] public interface IEndpointNotifications {
  [PreserveSig] int OnDeviceStateChanged([MarshalAs(UnmanagedType.LPWStr)] string id,uint state);
  [PreserveSig] int OnDeviceAdded([MarshalAs(UnmanagedType.LPWStr)] string id);
  [PreserveSig] int OnDeviceRemoved([MarshalAs(UnmanagedType.LPWStr)] string id);
  [PreserveSig] int OnDefaultDeviceChanged(int flow,int role,[MarshalAs(UnmanagedType.LPWStr)] string id);
  [PreserveSig] int OnPropertyValueChanged([MarshalAs(UnmanagedType.LPWStr)] string id,NotificationKey key);
 }
 [ComVisible(true),ClassInterface(ClassInterfaceType.None)] public sealed class EndpointNotice : IEndpointNotifications {
  int pending; public bool Take(){return Interlocked.Exchange(ref pending,0)!=0;} int Hint(){Interlocked.Exchange(ref pending,1);return 0;}
  public int OnDeviceStateChanged(string id,uint state){return Hint();} public int OnDeviceAdded(string id){return Hint();} public int OnDeviceRemoved(string id){return Hint();}
  public int OnDefaultDeviceChanged(int flow,int role,string id){return Hint();} public int OnPropertyValueChanged(string id,NotificationKey key){return Hint();}
 }
 internal static partial class AudioProbe {
  // Dedicated background MTA: registration can block but never runs on UI thread; callback only sets a bit.
  internal sealed class NoticeWatcher {
   readonly EndpointNotice notice=new EndpointNotice(); int stopping,status;
   internal NoticeWatcher(){var t=new Thread(Run);t.IsBackground=true;t.SetApartmentState(ApartmentState.MTA);t.Start();}
   internal bool Take(){return notice.Take();} internal int Status{get{return Interlocked.CompareExchange(ref status,0,0);}}
   internal void Stop(){Interlocked.Exchange(ref stopping,1);}
   void Run(){Enumerator e=null;IntPtr p=IntPtr.Zero;bool registered=false;
    try{e=OpenEnumerator();p=Marshal.GetComInterfaceForObject(notice,typeof(IEndpointNotifications));Check(e.RegisterEndpointNotificationCallback(p));registered=true;Interlocked.Exchange(ref status,1);
     while(Interlocked.CompareExchange(ref stopping,0,0)==0)Thread.Sleep(200);
    }catch{Interlocked.Exchange(ref status,-1);}finally{if(registered)try{e.UnregisterEndpointNotificationCallback(p);}catch{} if(p!=IntPtr.Zero)Marshal.Release(p);Release(e);GC.KeepAlive(notice);}
   }
  }
 }
}
