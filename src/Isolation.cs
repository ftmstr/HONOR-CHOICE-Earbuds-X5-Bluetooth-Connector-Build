using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Security.AccessControl;
using System.Security.Principal;
namespace X5Compat {
    // Cooperative machine-wide serialization for this build. This is not durable
    // transaction ownership, a security boundary against the same user, or proof
    // that an abandoned operation did not reach Windows. Other users may be denied.
    internal sealed class OwnershipLease : IDisposable {
        internal const string ProductionName=@"Global\X5Compat.Native.Ownership.v020";
        Mutex gate;
        OwnershipLease(Mutex owned) { gate=owned; }
        internal static OwnershipLease Acquire(string name) {
            var security=new MutexSecurity();
            SecurityIdentifier user;
            using(var identity=WindowsIdentity.GetCurrent()) user=identity.User;
            if(user==null)throw new InvalidOperationException("OWNERSHIP_IDENTITY_UNKNOWN");
            security.SetOwner(user);
            security.SetAccessRuleProtection(true,false);
            foreach(var sid in new[]{user,new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null)})
                security.AddAccessRule(new MutexAccessRule(sid,MutexRights.FullControl,AccessControlType.Allow));
            bool created;
            var mutex=new Mutex(false,name,out created,security);
            bool held=false;
            try {
                try { held=mutex.WaitOne(0); }
                catch(AbandonedMutexException) { held=true; throw new InvalidOperationException("OWNERSHIP_ABANDONED"); }
                if(!held)throw new InvalidOperationException("OWNERSHIP_BUSY");
                var result=new OwnershipLease(mutex); mutex=null; held=false; return result;
            } finally {
                if(mutex!=null) { try { if(held)mutex.ReleaseMutex(); } finally { mutex.Dispose(); } }
            }
        }
        public void Dispose() {
            if(gate==null)return;
            var m=gate; gate=null;
            try { m.ReleaseMutex(); } finally { m.Dispose(); }
        }
    }
    // All native work runs in a separate executable. No shell, no arbitrary command arguments.
    internal static class Isolated {
        static bool uncertain;
        static readonly object Gate=new object();
        internal static string Run(string verb, ulong address, int timeoutMs) {
            lock(Gate) {
                if(uncertain)throw new InvalidOperationException("Önceki işçi sonucu belirsiz; bu oturumda yeni native işlem engellendi.");
                if(!Worker.ValidVerb(verb) || address>0xffffffffffffUL || (Worker.NeedsTarget(verb) != (address!=0)) || timeoutMs<1000 || timeoutMs>180000)throw new ArgumentException("Geçersiz işlem");
                Worker.RequireQualifiedOperation(verb); // Before spawning any worker.
                string path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"X5Worker-v0.7.0.exe");
                var start=new ProcessStartInfo(path,verb+" "+address.ToString("X12",CultureInfo.InvariantCulture)) { UseShellExecute=false, CreateNoWindow=true, RedirectStandardOutput=true, RedirectStandardError=true, StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8 };
                using(var p=new Process { StartInfo=start }) {
                    var clock=Stopwatch.StartNew();
                    if(!p.Start())throw new InvalidOperationException("İşçi başlatılamadı.");
                    try {
                        // Drain both streams concurrently, bounded capture; no unbounded WaitForExit().
                        var stdout=Task.Factory.StartNew(()=>ReadBounded(p.StandardOutput),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
                        var stderr=Task.Factory.StartNew(()=>ReadBounded(p.StandardError),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
                        int remaining=Math.Max(0,timeoutMs-(int)clock.ElapsedMilliseconds);
                        if(!p.WaitForExit(remaining))throw new TimeoutException("Native işlem zaman aşımı.");
                        remaining=Math.Max(0,timeoutMs-(int)clock.ElapsedMilliseconds);
                        if(!Task.WaitAll(new Task[]{stdout,stderr},remaining))throw new TimeoutException("İşçi çıktı zaman aşımı.");
                        if(p.ExitCode!=0)throw new InvalidOperationException("İşçi kodu="+p.ExitCode+" | "+stderr.Result);
                        return stdout.Result;
                    } catch {
                        // Termination cannot cancel already submitted OS work; never replay a mutation automatically.
                        uncertain=true;
                        try { if(!p.HasExited) { p.Kill(); p.WaitForExit(2000); } } catch { }
                        throw;
                    }
                }
            }
        }
        static string ReadBounded(StreamReader reader) {
            var sb=new StringBuilder(); var buf=new char[4096]; int n; bool overflow=false;
            while((n=reader.Read(buf,0,buf.Length))!=0) { if(sb.Length+n>262144)overflow=true; else if(!overflow)sb.Append(buf,0,n); }
            if(overflow)throw new InvalidDataException("İşçi çıktı sınırı"); return sb.ToString();
        }
        internal static List<Native.Device> Scan() {
            var list=new List<Native.Device>(); var ids=new HashSet<ulong>();
            foreach(string line in Run("scan",0,45000).Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries)) {
                var fields=line.Split('|'); ulong address;
                if(fields.Length!=3||fields[0].Length!=12||!ulong.TryParse(fields[0],NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture,out address)||address==0||address>0xffffffffffffUL||!ids.Add(address)|| (fields[1]!="0"&&fields[1]!="1")||(fields[2]!="0"&&fields[2]!="1"))throw new InvalidDataException("Tarama yanıtı geçersiz");
                var d=Native.Device.New(); d.Address=address; d.Name="HONOR CHOICE EARBUDS X5"; d.Authenticated=fields[1]=="1"?1:0; d.Connected=fields[2]=="1"?1:0; list.Add(d);
            } return list;
        }
    }
    internal static class MutationFence {
        // Durable per-user/address marker. A crash/timeout keeps it; only read-only operations remain available.
        internal static string Run(Native.Device d,bool pair) {
            if(Journal.Exists(d.Address))return "BLOCKED: Önceki işlem kaydı mevcut.";
            d=Native.Refresh(d);
            if(pair && d.Authenticated!=0)return "Cihaz zaten eşleşmiş.";
            if(!pair && d.Authenticated==0)return "BLOCKED: Eşleşme yok.";
            Guid container=Guid.Empty;
            if(pair)Journal.Create(d.Address,"PAIR "+DateTime.UtcNow.ToString("o"));
            else {
                container=AudioProbe.TargetContainer(d.Address);
                var baseline=Native.Services(d);
                Journal.Create(d.Address,"X5V04|REPAIR|"+container.ToString("D")+"|"+Journal.Mask(baseline));
            }
            bool complete=false; string report=pair?Native.Pair(d):Advanced.Repair(d,container,out complete);
            var current=Native.Refresh(d); bool verified=current.Authenticated!=0;
            if(!pair && verified) { var installed=Native.Services(current); verified=complete&&AudioProbe.TargetContainer(current.Address)==container&&installed.Contains(Native.Stereo)&&installed.Contains(Native.HandsFree); }
            // A repair snapshot is retained on any uncertainty; never disable profiles based on a delta alone.
            if(verified)Journal.Complete(d.Address);
            else report+="\r\nPENDING: Sonuç tam doğrulanmadı; sonraki yazma işlemleri engellendi. Salt okunur tanı kullanılabilir.";
            return report;
        }
    }
    internal static class Worker {
        internal static bool ValidVerb(string s) { return s=="scan"||s=="radio"||s=="pair"||s=="inspect"||s=="report"||s=="repair"||s=="recover"||s=="reconnect"||s=="reconcile"||s=="auto"||s=="wasapi"||s=="render"||s=="capture"||s=="battery"||s=="media"; }
        internal static bool NeedsTarget(string s) { return s!="scan"&&s!="radio"; }
        // Explicit conservative gate until atomic production path/ownership is proven.
        internal static void RequireQualifiedOperation(string verb) {
            // Explicit diagnostic allowlist: newly added or unknown verbs remain blocked.
            if(Journal.NeedsNativeFence(verb)||verb=="reconcile"||
               !(verb=="scan"||verb=="radio"||verb=="inspect"||verb=="report"||verb=="battery"||verb=="media"))
                throw new InvalidOperationException("BLOCKED_UNQUALIFIED_TRANSACTION_PATH");
        }
        [STAThread] static int Main(string[] args) {
            Console.OutputEncoding=new UTF8Encoding(false); ulong a;
            if(args.Length!=2||!ValidVerb(args[0])||args[1].Length!=12||!ulong.TryParse(args[1],NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture,out a)||a>0xffffffffffffUL||NeedsTarget(args[0])!=(a!=0))return 2;
            try { RequireQualifiedOperation(args[0]);
              using(var shared=OwnershipLease.Acquire(OwnershipLease.ProductionName))
              using(var gate=new Mutex(false,@"Local\X5Compat.Native.v03")) {
                bool held=false;
                try { try { held=gate.WaitOne(0); }catch(AbandonedMutexException){held=true; throw new InvalidOperationException("Önceki işçi yarıda kaldı; işlem engellendi.");} if(!held)throw new InvalidOperationException("Başka native işçi etkin.");
                    if(Journal.NeedsNativeFence(args[0])&&Journal.NativePending())throw new InvalidOperationException("Native laboratuvar işlem kaydı mevcut; değişiklik ve ses oturumu engellendi.");
                    if(args[0]=="scan") { int error; if(!Native.RadioPresent(out error))throw new InvalidOperationException(Native.Code((uint)error)); foreach(var d in Native.Scan())Console.WriteLine(d.Address.ToString("X12")+"|"+(d.Authenticated!=0?1:0)+"|"+(d.Connected!=0?1:0)); }
                    else if(args[0]=="radio")Console.Write(Native.RadioReport());
                    else { var d=Native.Device.New(); d.Address=a; d.Name="HONOR CHOICE EARBUDS X5"; d=Native.Refresh(d);
                        switch(args[0]) { case "pair": Console.Write(MutationFence.Run(d, true));break; case "inspect": Console.Write(Native.Inspect(d));break; case "report": Console.Write(Advanced.Report(d));break; case "repair": Console.Write(MutationFence.Run(d, false));break; case "recover":Console.Write(Recovery.Run(d));break; case "reconnect":Console.Write(AudioProbe.Reconnect(d));break; case "reconcile":Console.WriteLine(AuditReview.Inspect(d.Address));Console.Write(Journal.Inspect(d));break; case "auto":Console.Write(AudioProbe.Reconnect(d,true));break; case "wasapi":Console.Write(AudioProbe.Wasapi(d));break; case "render": Console.Write(AudioProbe.StreamTest(d,false));break; case "capture": Console.Write(AudioProbe.StreamTest(d,true));break; case "battery": Console.Write(AudioProbe.Battery(d));break; case "media": Console.Write(AudioProbe.Media(d));break; }
                    } return 0;
                } finally { if(held)gate.ReleaseMutex(); }
            }} catch(Exception e) { Console.Error.WriteLine(e.GetType().Name+": "+e.Message); return 1; }
        }
    }
}
