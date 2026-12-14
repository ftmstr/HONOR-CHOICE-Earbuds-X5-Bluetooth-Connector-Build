using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
namespace X5Compat {
 internal static partial class AudioProbe {
  [ComImport,Guid("F294ACFC-3146-4483-A7BF-ADDCA7C260E2"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface RenderClient {
   [PreserveSig] int GetBuffer(uint frames,out IntPtr data);
   [PreserveSig] int ReleaseBuffer(uint frames,uint flags);
  }
  [ComImport,Guid("C8ADBD64-E71E-48a0-A4DE-185C395CD317"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)] interface CaptureClient {
   [PreserveSig] int GetBuffer(out IntPtr data,out uint frames,out uint flags,out ulong position,out ulong qpc);
   [PreserveSig] int ReleaseBuffer(uint frames);
   [PreserveSig] int GetNextPacketSize(out uint frames);
  }
  static object Service(AudioClient client,Type type) {
   Guid iid=type.GUID;IntPtr p=IntPtr.Zero;
   try {Check(client.GetService(ref iid,out p));if(p==IntPtr.Zero)throw new InvalidOperationException("Boş ses servisi");return Marshal.GetObjectForIUnknown(p);}
   finally {if(p!=IntPtr.Zero)Marshal.Release(p);}
  }
  internal static uint AvailableFrames(uint capacity,uint padding) {
   if(capacity==0||capacity>384000||padding>capacity)throw new ArgumentException("Buffer bounds");return capacity-padding;
  }
  static void VerifyStream(Native.Device d,Guid target,Enumerator e,Candidate chosen,Endpoint ep,int flow) {
   d=Native.Refresh(d);Candidate current=Find(e,target,flow);uint state;Check(ep.GetState(out state));
   if(d.Authenticated==0||d.Connected==0||Journal.Exists(d.Address)||TargetContainer(d.Address)!=target||!Same(chosen,current)||current.State!=1||state!=1||ReadContainer(ep)!=target||!String.Equals(EndpointId(ep),chosen.EndpointId,StringComparison.Ordinal)||!String.Equals(AdapterId(ep),chosen.Id,StringComparison.Ordinal))throw new InvalidOperationException("Hedef ses kimliği/durumu değişti");
  }
  // Explicit, bounded test: render silence; capture packet metadata only, never dereference or persist samples.
  internal static string StreamTest(Native.Device d,bool capture) {
   int flow=capture?1:0;d=Native.Refresh(d);if(d.Authenticated==0||d.Connected==0||Journal.Exists(d.Address))return "BLOCKED: eşleşme/bağlantı/temiz işlem gerekli";
   Guid target=TargetContainer(d.Address);Enumerator e=null;Endpoint ep=null;AudioClient client=null;RenderClient render=null;CaptureClient input=null;IntPtr format=IntPtr.Zero;bool started=false;
   try {
    e=OpenEnumerator();Candidate chosen=Find(e,target,flow);if(chosen.State!=1)return "BLOCKED: aktif tekil hedef yok";
    Check(e.GetDevice(chosen.EndpointId,out ep));VerifyStream(d,target,e,chosen,ep,flow);
    client=(AudioClient)Activate(ep,typeof(AudioClient));Check(client.GetMixFormat(out format));if(format==IntPtr.Zero)throw new InvalidOperationException("Mix format yok");
    int channels=(ushort)Marshal.ReadInt16(format,2),bits=(ushort)Marshal.ReadInt16(format,14),align=(ushort)Marshal.ReadInt16(format,12);uint rate=unchecked((uint)Marshal.ReadInt32(format,4));
    if(!FormatSane(channels,rate,bits,align))return "BLOCKED: mix format sınırı";
    Check(client.Initialize(0,0,1000000,0,format,IntPtr.Zero));uint capacity;Check(client.GetBufferSize(out capacity));AvailableFrames(capacity,0);
    if(capture)input=(CaptureClient)Service(client,typeof(CaptureClient));else render=(RenderClient)Service(client,typeof(RenderClient));
    VerifyStream(d,target,e,chosen,ep,flow);
    if(!capture){IntPtr data;Check(render.GetBuffer(capacity,out data));Check(render.ReleaseBuffer(capacity,2));}
    Check(client.Start());started=true;var clock=Stopwatch.StartNew();ulong frames=0;int packets=0,glitches=0;
    while(clock.ElapsedMilliseconds<1500 && packets<256) {
     Thread.Sleep(20);
     if(capture) {
      uint next;Check(input.GetNextPacketSize(out next));if(next==0)continue;
      if(next>capacity)throw new InvalidOperationException("Capture packet bounds");
      IntPtr data;uint count,flags;ulong pos,qpc;int hr=input.GetBuffer(out data,out count,out flags,out pos,out qpc);Check(hr);if(hr==0x08890001)continue;if(hr!=0)throw new InvalidOperationException("Capture result");
      try {if(count==0||count>capacity||count!=next)throw new InvalidOperationException("Capture frame mismatch");frames+=count;packets++;if((flags&1)!=0)glitches++;}
      finally {Check(input.ReleaseBuffer(count));}
     } else {
      uint padding;Check(client.GetCurrentPadding(out padding));uint free=AvailableFrames(capacity,padding);if(free==0)continue;IntPtr data;Check(render.GetBuffer(free,out data));Check(render.ReleaseBuffer(free,2));frames+=free;packets++;
     }
    }
    Check(client.Stop());started=false;VerifyStream(d,target,e,chosen,ep,flow);
    return (frames>0?"BUFFER_ACTIVITY_OBSERVED":"NO_BUFFER_ACTIVITY")+": "+(capture?"capture (samples discarded)":"silent render")+" frames="+frames+" packets="+packets+" glitches="+glitches+"; fiziksel ses/mikrofon kalitesi NOT_RUN.";
   } finally {if(started&&client!=null)try{client.Stop();}catch{} Release(input);Release(render);Release(client);if(format!=IntPtr.Zero)Marshal.FreeCoTaskMem(format);Release(ep);Release(e);}
  }
 }
}
