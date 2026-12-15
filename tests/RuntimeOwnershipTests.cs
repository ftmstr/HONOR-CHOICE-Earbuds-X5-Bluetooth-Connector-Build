using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
namespace X5Compat {
 internal static class RuntimeOwnershipTests {
  static int count;
  static readonly byte[] Payload=Encoding.ASCII.GetBytes("X5_TUR020_INERT_RECORD");
  static void Check(bool ok,string name){if(!ok)throw new InvalidOperationException(name);count++;Console.WriteLine("PASS "+name);}
  static bool Blocked(Action a){try{a();return false;}catch(InvalidOperationException e){return e.Message=="BLOCKED_UNQUALIFIED_TRANSACTION_PATH";}}
  static int Child(string verb,string arg) {
   var info=new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,verb+" \""+arg+"\""){UseShellExecute=false,CreateNoWindow=true};
   using(var p=Process.Start(info)){if(p==null)throw new InvalidOperationException("Child start");if(!p.WaitForExit(10000)){p.Kill();p.WaitForExit(2000);throw new TimeoutException("Child deadline");}return p.ExitCode;}
  }
  static int RunChild(string verb,string arg){
   if(verb=="probe"||verb=="abandon"){
    try{using(var owned=OwnershipLease.Acquire(arg)){if(verb=="abandon")Environment.Exit(0);return 0;}}
    catch(InvalidOperationException e){if(e.Message=="OWNERSHIP_BUSY")return 21;if(e.Message=="OWNERSHIP_ABANDONED")return 22;throw;}
   }
   if(verb=="read-held"){
    try{using(var f=new FileStream(arg,FileMode.Open,FileAccess.Read,FileShare.ReadWrite)){return 25;}}
    catch(IOException e){return (e.HResult&0xffff)==32?0:26;}
   }
   if(verb=="marker-exit"){
    using(var f=Journal.OpenNewQualificationRecord(arg,Payload)){Environment.Exit(0);}return 27;
   }
   return 28;
  }
  static int Main(string[] args){
   if(args.Length==2)return RunChild(args[0],args[1]);
   if(args.Length!=0)return 2;
   string name=@"Global\X5Compat.Qualification.TUR020."+Guid.NewGuid().ToString("N");
   Mutex observer;
   using(var first=OwnershipLease.Acquire(name)){
    observer=Mutex.OpenExisting(name);
    Check(Child("probe",name)==21,"GLOBAL_CROSS_PROCESS_BUSY");
   }
   using(observer){
    Check(Child("probe",name)==0,"GLOBAL_RELEASE_REACQUIRE");
    Check(Child("abandon",name)==0&&Child("probe",name)==22,"GLOBAL_ABANDONMENT_REJECTED");
   }
   bool safe=true;
   foreach(string v in new[]{"pair","repair","recover","reconnect","auto","wasapi","render","capture","reconcile"})safe &= Blocked(()=>Worker.RequireQualifiedOperation(v));
   foreach(string v in new[]{"scan","radio","inspect","report","battery","media"})Worker.RequireQualifiedOperation(v);
   safe &= Blocked(()=>Isolated.Run("pair",1,1000));
   Check(safe,"PRODUCTION_COMMAND_GATE_BEFORE_SPAWN");
   Check(Blocked(()=>Journal.Create(0,"fixture"))&&Blocked(()=>Journal.Note(0,"TEST"))&&Blocked(()=>Journal.Complete(0)),"LEGACY_JOURNAL_WRITE_DELETE_BLOCKED");
   string root=Path.Combine(Path.GetTempPath(),"X5-TUR020-"+Guid.NewGuid().ToString("N"));
   var dirAcl=new DirectorySecurity(); SecurityIdentifier user;
   using(var identity=WindowsIdentity.GetCurrent())user=identity.User;
   dirAcl.SetOwner(user);dirAcl.SetAccessRuleProtection(true,false);
   dirAcl.AddAccessRule(new FileSystemAccessRule(user,FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
   Directory.CreateDirectory(root,dirAcl);
   string heldPath=Path.Combine(root,"held.pending"),exitPath=Path.Combine(root,"exit.pending");
   try{
    using(var f=Journal.OpenNewQualificationRecord(heldPath,Payload)){
     var acl=f.GetAccessControl();
     Check(acl.AreAccessRulesProtected&&user.Equals(acl.GetOwner(typeof(SecurityIdentifier)))&&Child("read-held",heldPath)==0,"EXCLUSIVE_HANDLE_AND_PROTECTED_DACL");
    }
    if(Child("marker-exit",exitPath)!=0)throw new InvalidOperationException("Marker process exit");
    bool collision=false;
    try{using(var f=Journal.OpenNewQualificationRecord(exitPath,new byte[]{42})){} }catch(IOException e){collision=(e.HResult&0xffff)==80||(e.HResult&0xffff)==183;}
    Check(collision&&Convert.ToBase64String(File.ReadAllBytes(exitPath))==Convert.ToBase64String(Payload),"PROCESS_EXIT_RETAINS_MARKER_AND_REJECTS_DUPLICATE");
   }finally{File.Delete(heldPath);File.Delete(exitPath);Directory.Delete(root);}
   if(count!=7)throw new InvalidOperationException("Count");
   Console.WriteLine("TUR020_RUNTIME_PASS=7/7; SAME_USER_PROCESSES_ONLY; PRODUCTION_JOURNAL=BLOCKED; BLUETOOTH=NOT_RUN");return 0;
  }
 }
}
