using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Reflection;
using System.Text;
using System.Threading;

namespace X5Compat {
    // Fixed CI fixture only. No external target PID, device, path or production journal.
    internal static class LifecycleFixture {
        const uint WAIT_OBJECT_0=0, WAIT_TIMEOUT=258;
        const uint CREATE_SUSPENDED=4, EXTENDED_STARTUPINFO_PRESENT=0x80000;
        const uint KILL_ON_JOB_CLOSE=0x2000, ACTIVE_PROCESS=8;
        const int BasicAccounting=1, ExtendedLimits=9;
        const uint TimeoutExit=36;
        [StructLayout(LayoutKind.Sequential)] internal struct BasicLimit {
            public long PerProcess, PerJob; public uint Flags;
            public UIntPtr MinWorkingSet, MaxWorkingSet; public uint ActiveLimit;
            public UIntPtr Affinity; public uint PriorityClass, SchedulingClass;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct IoCounters {
            public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct ExtendedLimit {
            public BasicLimit Basic; public IoCounters Io;
            public UIntPtr ProcessMemory, JobMemory, PeakProcess, PeakJob;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct Accounting {
            public long TotalUser, TotalKernel, PeriodUser, PeriodKernel;
            public uint Faults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct Startup {
            public uint cb; public IntPtr reserved, desktop, title;
            public uint x,y,xSize,ySize,xChars,yChars,fill,flags;
            public ushort show,reserved2Count; public IntPtr reserved2,stdIn,stdOut,stdErr;
        }
        [StructLayout(LayoutKind.Sequential)] internal struct StartupEx { public Startup Start; public IntPtr Attr; }
        [StructLayout(LayoutKind.Sequential)] internal struct ProcessInfo {
            public IntPtr Process, Thread; public uint Pid,Tid;
        }
        [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr attrs,string name);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job,int kind,ref ExtendedLimit limits,uint size);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job,int kind,out Accounting data,uint size,out uint returned);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool InitializeProcThreadAttributeList(IntPtr attrs,int count,uint flags,ref UIntPtr size);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool UpdateProcThreadAttribute(IntPtr attrs,uint flags,UIntPtr key,IntPtr value,UIntPtr size,IntPtr previous,IntPtr returned);
        [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr attrs);
        [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern bool CreateProcessW(string app,StringBuilder cmd,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr env,string cwd,ref StartupEx si,out ProcessInfo pi);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool member);
        [DllImport("kernel32.dll",SetLastError=true)] static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h,uint ms);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h,out uint code);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool TerminateJobObject(IntPtr h,uint code);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        static uint Size(Type t) { return checked((uint)Marshal.SizeOf(t)); }
        static void Require(bool ok,string operation) { if(!ok)throw new InvalidOperationException(operation+"; WIN32="+Marshal.GetLastWin32Error()); }
        static bool Empty(IntPtr job) {
            var clock=Stopwatch.StartNew();
            do {
                Accounting a; uint returned;
                Require(QueryInformationJobObject(job,BasicAccounting,out a,Size(typeof(Accounting)),out returned),"job accounting");
                if(a.ActiveProcesses==0)return true;
                Thread.Sleep(20);
            } while(clock.ElapsedMilliseconds<5000);
            return false;
        }
        static uint Exited(IntPtr process) {
            Require(WaitForSingleObject(process,5000)==WAIT_OBJECT_0,"retained process wait");
            uint code; Require(GetExitCodeProcess(process,out code),"exit code"); return code;
        }
        static void Run(string mode) {
            if(mode!="normal"&&mode!="timeout"&&mode!="limit"&&mode!="close")throw new ArgumentException("fixed mode");
            string file=Assembly.GetExecutingAssembly().Location;
            IntPtr job=IntPtr.Zero, attrs=IntPtr.Zero, slot=IntPtr.Zero;
            bool initialized=false; ProcessInfo pi=new ProcessInfo();
            try {
                job=CreateJobObjectW(IntPtr.Zero,null); Require(job!=IntPtr.Zero,"create job");
                var lim=new ExtendedLimit(); lim.Basic.Flags=KILL_ON_JOB_CLOSE|ACTIVE_PROCESS; lim.Basic.ActiveLimit=1;
                Require(SetInformationJobObject(job,ExtendedLimits,ref lim,Size(typeof(ExtendedLimit))),"set job limits");
                UIntPtr bytes=UIntPtr.Zero;
                Require(!InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref bytes)&&Marshal.GetLastWin32Error()==122&&bytes!=UIntPtr.Zero,"attribute size");
                attrs=Marshal.AllocHGlobal(checked((int)bytes.ToUInt64()));
                Require(InitializeProcThreadAttributeList(attrs,1,0,ref bytes),"attribute init"); initialized=true;
                slot=Marshal.AllocHGlobal(IntPtr.Size); Marshal.WriteIntPtr(slot,job);
                // PROC_THREAD_ATTRIBUTE_JOB_LIST: creation-time membership, no create-then-assign fallback.
                Require(UpdateProcThreadAttribute(attrs,0,new UIntPtr(0x0002000d),slot,new UIntPtr((uint)IntPtr.Size),IntPtr.Zero,IntPtr.Zero),"job attribute");
                var si=new StartupEx(); si.Start.cb=Size(typeof(StartupEx)); si.Attr=attrs;
                string child=mode;
                var command=new StringBuilder("\""+file+"\" child-"+child);
                Require(CreateProcessW(file,command,IntPtr.Zero,IntPtr.Zero,false,CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT,IntPtr.Zero,AppDomain.CurrentDomain.BaseDirectory,ref si,out pi),"create fixed child");
                bool member; Require(IsProcessInJob(pi.Process,job,out member)&&member,"membership before resume");
                Require(ResumeThread(pi.Thread)==1,"resume");
                if(mode=="normal") {
                    Require(Exited(pi.Process)==0&&Empty(job),"normal exit and empty job");
                } else if(mode=="timeout") {
                    Require(WaitForSingleObject(pi.Process,750)==WAIT_TIMEOUT,"actual timeout");
                    Require(TerminateJobObject(job,TimeoutExit),"terminate owned job");
                    Require(Exited(pi.Process)==TimeoutExit&&Empty(job),"timeout exit and empty job");
                } else if(mode=="limit") {
                    uint code=Exited(pi.Process);
                    Require((code==20||code==21)&&Empty(job),"fixed second child denied and empty job");
                    Console.WriteLine("LIMIT_DENIAL="+(code==20?5:1816));
                } else {
                    Require(WaitForSingleObject(pi.Process,100)==WAIT_TIMEOUT,"child alive before close");
                    Require(CloseHandle(job),"close last job handle"); job=IntPtr.Zero;
                    uint closeCode=Exited(pi.Process);
                    // Natural completion of the dedicated close fixture uses sentinel 73.
                    Require(closeCode!=73&&closeCode!=259,"kill-on-close retained process wait and non-natural exit");
                    Console.WriteLine("CLOSE_EXIT="+closeCode);
                }
                Console.WriteLine("PASS "+mode.ToUpperInvariant());
            } finally {
                // No arbitrary PID lookup or fallback to a different process.
                if(job!=IntPtr.Zero) { TerminateJobObject(job,99); CloseHandle(job); }
                if(pi.Process!=IntPtr.Zero) { WaitForSingleObject(pi.Process,5000); CloseHandle(pi.Process); }
                if(pi.Thread!=IntPtr.Zero)CloseHandle(pi.Thread);
                if(initialized)DeleteProcThreadAttributeList(attrs);
                if(attrs!=IntPtr.Zero)Marshal.FreeHGlobal(attrs);
                if(slot!=IntPtr.Zero)Marshal.FreeHGlobal(slot);
            }
        }
        static int Child(string mode) {
            bool member; if(!IsProcessInJob(GetCurrentProcess(),IntPtr.Zero,out member)||!member)return 2;
            if(mode=="child-normal")return 0;
            if(mode=="child-timeout"){Thread.Sleep(15000);return 0;}
            if(mode=="child-close"){Thread.Sleep(15000);return 73;}
            if(mode=="child-leaf")return 77;
            if(mode!="child-limit")return 2;
            try {
                using(var p=Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location,"child-leaf"){UseShellExecute=false,CreateNoWindow=true})) {
                    if(p!=null)p.WaitForExit(1000);
                    return 98; // Unexpected successful creation; parent owns cleanup.
                }
            } catch(Win32Exception e) { return e.NativeErrorCode==5?20:e.NativeErrorCode==1816?21:97; }
        }
        static int Main(string[] args) {
            if(args.Length==1)return Child(args[0]);
            if(args.Length!=0)return 2;
            try {
                Require(Size(typeof(StartupEx))==(IntPtr.Size==8?112u:72u),"STARTUPINFOEX ABI");
                Require(Size(typeof(ExtendedLimit))==(IntPtr.Size==8?144u:112u),"JOB limits ABI");
                Require(Size(typeof(Accounting))==48,"JOB accounting ABI");
                foreach(string mode in new[]{"normal","timeout","limit","close"})Run(mode);
                Console.WriteLine("TUR029_RUNTIME_PASS=4/4; FIXTURE_ONLY; PRODUCTION_AUTHORIZATION=BLOCKED; BLUETOOTH=NOT_RUN"); return 0;
            } catch(Exception e) { Console.Error.WriteLine(e.Message); return 1; }
        }
    }
}
