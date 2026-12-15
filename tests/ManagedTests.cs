using System;
namespace X5Compat {
 internal static class ManagedTests {
  static int count;
  static void Check(bool b) { if(!b)throw new Exception("Failed test "+(count+1));count++; }
  static byte[] Hex(string s) { var b=new byte[s.Length/2];for(int i=0;i<b.Length;i++)b[i]=Convert.ToByte(s.Substring(i*2,2),16);return b; }
  static void Main() {
   Guid stereo=Native.Stereo;
   Check(SdpRecord.HasServiceClass(Hex("3508090001350319110B"),stereo));
   Check(SdpRecord.HasServiceClass(Hex("350A09000135051A0000110B"),stereo));
   Check(SdpRecord.HasServiceClass(Hex("351609000135111C0000110B00001000800000805F9B34FB"),stereo));
   Check(!SdpRecord.HasServiceClass(Hex("3508090004350319110B"),stereo));
   Check(!SdpRecord.HasServiceClass(Hex("3508090001350319111E"),stereo));
   Check(!SdpRecord.HasServiceClass(Hex("350809000135031911"),stereo));
   Check(!SdpRecord.HasServiceClass(Hex("3508090001350319110B00"),stereo));
   Check(!SdpRecord.HasServiceClass(Hex("3510090001350319110B090001350319110B"),stereo));
   foreach(bool t in new[]{false,true})foreach(bool p in new[]{false,true})foreach(bool u in new[]{false,true})foreach(bool i in new[]{false,true})foreach(Evidence e in Enum.GetValues(typeof(Evidence))) {
    RepairAction expected=!t||!p||!u?RepairAction.Block:i?RepairAction.Skip:e==Evidence.Present?RepairAction.Enable:RepairAction.Block;
    Check(RepairPolicy.Decide(t,p,u,i,e)==expected);
   }
   Check(Sdp.Complete(0,0,0)==Evidence.Absent);
   Check(Sdp.Complete(1,1,0)==Evidence.Present);
   Check(Sdp.Complete(2,2,0)==Evidence.Present);
   Check(Sdp.Complete(2,1,1)==Evidence.Unknown);
   Check(Sdp.Complete(1,0,1)==Evidence.Unknown);
   Check(Sdp.Complete(64,64,0)==Evidence.Unknown);
   Check(Sdp.Complete(2,1,0)==Evidence.Unknown);
   Check(Sdp.Complete(-1,0,0)==Evidence.Unknown);
   Check(Recovery.Retry(Evidence.Present)); Check(Recovery.Retry(Evidence.Absent)); Check(!Recovery.Retry(Evidence.Unknown));
   foreach(string verb in new[]{"scan","radio","pair","inspect","report","repair","recover"})Check(Worker.ValidVerb(verb));
   Check(!Worker.ValidVerb("repair & echo")); Check(!Worker.ValidVerb(null));
   Check(!Worker.NeedsTarget("scan")); Check(!Worker.NeedsTarget("radio")); Check(Worker.NeedsTarget("recover"));
   Check(Worker.ValidVerb("reconnect")); Check(Worker.ValidVerb("reconcile"));
   Check(Worker.NeedsTarget("reconnect")); Check(Worker.NeedsTarget("reconcile"));
   Check(AudioProbe.BluetoothFilter(@"\\?\BTHENUM#abc")); Check(AudioProbe.BluetoothFilter(@"\\?\bthhfenum#abc"));
   Check(!AudioProbe.BluetoothFilter(@"\\?\USB#abc")); Check(!AudioProbe.BluetoothFilter(null));
   Check(System.Runtime.InteropServices.Marshal.SizeOf(typeof(AudioProbe.KsProperty))==24);
   Guid parsed; int before; string id="12345678-1234-1234-1234-123456789abc";
   Check(Journal.ParseReconnect("X5V04|RECONNECT|"+id,out parsed)&&parsed==new Guid(id));
   Check(!Journal.ParseReconnect("X5V04|RECONNECT|"+Guid.Empty.ToString("D"),out parsed));
   Check(!Journal.ParseReconnect("PAIR 2026",out parsed));
   Check(!Journal.ParseReconnect("X5V04|RECONNECT|"+id+"|extra",out parsed));
   Check(Journal.ParseRepair("X5V04|REPAIR|"+id+"|3",out parsed,out before)&&before==3);
   Check(!Journal.ParseRepair("X5V04|REPAIR|"+id+"|4",out parsed,out before));
   Check(!Journal.ParseRepair("X5V04|REPAIR|"+id+"|03",out parsed,out before));
   for(int b=0;b<4;b++)for(int c=0;c<4;c++) {
    Check(Journal.Added(b,c)==(c & ~b)); Check(Journal.Missing(b,c)==(b & ~c));
   }
   Check(Worker.ValidVerb("auto"));Check(Worker.ValidVerb("wasapi"));
   Check(Worker.NeedsTarget("auto"));Check(Worker.NeedsTarget("wasapi"));
   var arm=new AutoArm();Check(!arm.Armed);Check(arm.Take(1,false,0)==0);
   arm.Arm(1,0);Check(arm.Take(1,false,14999)==0);Check(arm.Take(1,false,15000)==1);Check(arm.Take(1,false,16000)==0);
   arm.Arm(1,0);arm.Hint(1);Check(arm.Take(1,false,2000)==0);Check(arm.Take(1,false,2001)==1);
   arm.Arm(1,0);Check(arm.Take(2,false,15000)==0);Check(!arm.Armed);
   arm.Arm(1,0);Check(arm.Take(1,true,15000)==0);Check(arm.Take(1,false,60000)==0);Check(!arm.Armed);
   arm.Arm(1,10);Check(arm.Take(1,false,9)==0);Check(!arm.Armed);arm.Arm(1,0);arm.Cancel();Check(arm.Take(1,false,15000)==0);
   Check(AudioProbe.FormatSane(2,48000,32,8));Check(AudioProbe.FormatSane(1,16000,16,2));Check(!AudioProbe.FormatSane(0,48000,32,0));Check(!AudioProbe.FormatSane(2,48000,32,4));Check(!AudioProbe.FormatSane(2,0,32,8));Check(!AudioProbe.FormatSane(2,48000,7,2));
   Check(Journal.ParseReconnect("X5V04|RECONNECT|"+id+"|TX=12345678123412341234123456789abc",out parsed));
   Check(!Journal.ParseReconnect("X5V04|RECONNECT|"+id+"|TX=bad",out parsed));
   Check(Journal.ParseRepair("X5V04|REPAIR|"+id+"|3|TX=12345678123412341234123456789abc",out parsed,out before)&&before==3);
   Check(!Journal.ParseRepair("X5V04|REPAIR|"+id+"|3|TX=00000000000000000000000000000000",out parsed,out before));
   foreach(string verb in new[]{"render","capture","battery","media"}){Check(Worker.ValidVerb(verb));Check(Worker.NeedsTarget(verb));}
   Check(AudioProbe.AvailableFrames(100,0)==100);Check(AudioProbe.AvailableFrames(100,100)==0);Check(AudioProbe.AvailableFrames(100,40)==60);
   foreach(uint[] pair in new[]{new uint[]{0,0},new uint[]{100,101},new uint[]{384001,0}}){bool rejected=false;try{AudioProbe.AvailableFrames(pair[0],pair[1]);}catch(ArgumentException){rejected=true;}Check(rejected);}
   Check(AudioProbe.BatteryValue(3,1,0));Check(AudioProbe.BatteryValue(3,1,100));Check(!AudioProbe.BatteryValue(3,1,101));Check(!AudioProbe.BatteryValue(7,1,50));Check(!AudioProbe.BatteryValue(3,2,50));
   var notice=new EndpointNotice();Check(!notice.Take());notice.OnDeviceAdded("x");notice.OnDeviceRemoved("x");Check(notice.Take());Check(!notice.Take());notice.OnDefaultDeviceChanged(0,0,null);Check(notice.Take());
   Check(System.Runtime.InteropServices.Marshal.SizeOf(typeof(NotificationKey))==20);
   string digest=AuditReview.Digest(new byte[]{1,2,3});string line="2026-12-14T00:00:00.0000000Z|"+digest+"|PENDING_CREATED";
   Check(AuditReview.ValidLine(line,digest));Check(!AuditReview.ValidLine(line+"|EXTRA",digest));Check(!AuditReview.ValidLine(line,new string('0',64)));Check(!AuditReview.ValidLine(line.Replace("PENDING_CREATED","invalid"),digest));
   foreach(string verb in new[]{"pair","repair","recover","reconnect","auto","wasapi","render","capture"})Check(Journal.NeedsNativeFence(verb));
   foreach(string verb in new[]{"scan","radio","inspect","report","reconcile","battery","media",null})Check(!Journal.NeedsNativeFence(verb));
   Check(Journal.Inspect(Native.Device.New())=="BLOCKED_UNQUALIFIED_JOURNAL_READ");
   Check(Journal.ClassifyLegacySnapshot(null)=="ABSENT_HOLD" && Journal.ClassifyLegacySnapshot(new byte[0])=="EMPTY_HOLD");
   Check(Journal.ClassifyLegacySnapshot(System.Text.Encoding.UTF8.GetBytes("X5V04|RECONNECT|"+id))=="LEGACY_RECONNECT_HOLD" && Journal.ClassifyLegacySnapshot(System.Text.Encoding.UTF8.GetBytes("X5V04|REPAIR|"+id+"|3|TX=12345678123412341234123456789abc"))=="LEGACY_REPAIR_HOLD");
   Check(Journal.ClassifyLegacySnapshot(new byte[]{0xff})=="INVALID_HOLD" && Journal.ClassifyLegacySnapshot(new byte[1025])=="INVALID_HOLD" && Journal.ClassifyLegacySnapshot(System.Text.Encoding.UTF8.GetBytes("X5V04|REPAIR|"+id+"|9"))=="LEGACY_UNKNOWN_HOLD");
   // Closed-world command admission: pure policy check, no worker launch.
   bool allDenied=true;
   foreach(string verb in new[]{null,"","future-diagnostic","SCAN","scan ","pair","repair","recover","reconnect","reconcile","auto","wasapi","render","capture"}){
    bool denied=false;try{Worker.RequireQualifiedOperation(verb);}catch(InvalidOperationException e){denied=e.Message=="BLOCKED_UNQUALIFIED_TRANSACTION_PATH";}allDenied &= denied;
   }
   foreach(string verb in new[]{"scan","radio","inspect","report","battery","media"})Worker.RequireQualifiedOperation(verb);
   Check(allDenied);
   Console.WriteLine(count+" PASS (managed tests; no Windows Bluetooth operations)");
  }
 }
}
