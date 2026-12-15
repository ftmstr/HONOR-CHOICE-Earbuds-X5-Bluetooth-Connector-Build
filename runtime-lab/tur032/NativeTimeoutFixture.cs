using System;
using System.IO;
using System.IO.Pipes;
using System.Threading.Tasks;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace X5Compat {
    // Fixed CI fixture only. No external target PID, device, path or production journal.
    internal static class NativeTimeoutFixture {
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
        // Bounded capture drains both channels to EOF. Overflow is never accepted.
        sealed class Capture { public byte[] Bytes; public bool Overflow; }
        static Capture ReadBounded(Stream pipe,int limit) {
            using(var mem=new MemoryStream()) {
                byte[] buf=new byte[256]; int n; bool overflow=false;
                while((n=pipe.Read(buf,0,buf.Length))!=0) {
                    if(mem.Length+n>limit)overflow=true;
                    if(!overflow)mem.Write(buf,0,n);
                }
                return new Capture{Bytes=mem.ToArray(),Overflow=overflow};
            }
        }
        static string Evaluate(Capture output,Capture error,uint code) {
            if(code!=0||output.Overflow||error.Overflow||error.Bytes.Length!=0)return "PROCESS_INVALID_HOLD";
            foreach(byte b in output.Bytes)if(b>127)return "PROCESS_INVALID_HOLD";
            string line=Encoding.ASCII.GetString(output.Bytes);
            if(line.EndsWith("\r\n",StringComparison.Ordinal))line=line.Substring(0,line.Length-2);
            else if(line.EndsWith("\n",StringComparison.Ordinal))line=line.Substring(0,line.Length-1);
            else return "PROCESS_INVALID_HOLD";
            if(line.IndexOfAny(new[]{'\r','\n'})>=0)return "PROCESS_INVALID_HOLD";
            return BridgeFixture.ClassifyFrame(line);
        }
        static string Run() {
            // Fixed sibling compiled from the existing inert native reader. No external command or arguments.
            string file=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"X5NativeTimeoutFixture.exe");
            using(var pin=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                string actual;using(var hash=SHA256.Create())actual=BitConverter.ToString(hash.ComputeHash(pin)).Replace("-","");
                if(!String.Equals(actual,Environment.GetEnvironmentVariable("X5_TUR032_NATIVE_HASH"),StringComparison.OrdinalIgnoreCase))return "IMAGE_DIGEST_HOLD";
                return RunPinnedFixture(file);
            }
        }
        static string RunPinnedFixture(string file) {
            IntPtr job=IntPtr.Zero,attrs=IntPtr.Zero,slots=IntPtr.Zero,jobSlot=IntPtr.Zero;
            bool initialized=false; ProcessInfo pi=new ProcessInfo();
            Task<Capture> stdout=null,stderr=null;
            using(var output=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable))
            using(var error=new AnonymousPipeServerStream(PipeDirection.In,HandleInheritability.Inheritable))
            using(var input=new AnonymousPipeServerStream(PipeDirection.Out,HandleInheritability.Inheritable)) {
                try {
                    job=CreateJobObjectW(IntPtr.Zero,null); Require(job!=IntPtr.Zero,"create job");
                    var lim=new ExtendedLimit(); lim.Basic.Flags=KILL_ON_JOB_CLOSE|ACTIVE_PROCESS;lim.Basic.ActiveLimit=1;
                    Require(SetInformationJobObject(job,ExtendedLimits,ref lim,Size(typeof(ExtendedLimit))),"set limits");
                    UIntPtr bytes=UIntPtr.Zero;
                    Require(!InitializeProcThreadAttributeList(IntPtr.Zero,2,0,ref bytes)&&Marshal.GetLastWin32Error()==122&&bytes!=UIntPtr.Zero,"attribute size");
                    attrs=Marshal.AllocHGlobal(checked((int)bytes.ToUInt64()));
                    Require(InitializeProcThreadAttributeList(attrs,2,0,ref bytes),"attribute init");initialized=true;
                    jobSlot=Marshal.AllocHGlobal(IntPtr.Size);Marshal.WriteIntPtr(jobSlot,job);
                    Require(UpdateProcThreadAttribute(attrs,0,new UIntPtr(0x0002000d),jobSlot,new UIntPtr((uint)IntPtr.Size),IntPtr.Zero,IntPtr.Zero),"job attribute");
                    // Inherit only the three fixture pipe endpoints, not the job or other handles.
                    var si=new StartupEx();si.Start.cb=Size(typeof(StartupEx));si.Attr=attrs;si.Start.flags=0x100;
                    si.Start.stdIn=input.ClientSafePipeHandle.DangerousGetHandle();si.Start.stdOut=output.ClientSafePipeHandle.DangerousGetHandle();si.Start.stdErr=error.ClientSafePipeHandle.DangerousGetHandle();
                    slots=Marshal.AllocHGlobal(3*IntPtr.Size);Marshal.WriteIntPtr(slots,0,si.Start.stdIn);Marshal.WriteIntPtr(slots,IntPtr.Size,si.Start.stdOut);Marshal.WriteIntPtr(slots,2*IntPtr.Size,si.Start.stdErr);
                    Require(UpdateProcThreadAttribute(attrs,0,new UIntPtr(0x00020002),slots,new UIntPtr((uint)(3*IntPtr.Size)),IntPtr.Zero,IntPtr.Zero),"handle list");
                    var command=new StringBuilder("\""+file+"\"");
                    Require(CreateProcessW(file,command,IntPtr.Zero,IntPtr.Zero,true,CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT,IntPtr.Zero,AppDomain.CurrentDomain.BaseDirectory,ref si,out pi),"create fixed child");
                    bool member;Require(IsProcessInJob(pi.Process,job,out member)&&member,"membership before resume");
                    output.DisposeLocalCopyOfClientHandle();error.DisposeLocalCopyOfClientHandle();input.DisposeLocalCopyOfClientHandle();input.Dispose();
                    stdout=Task.Factory.StartNew(()=>ReadBounded(output,2082),TaskCreationOptions.LongRunning);
                    stderr=Task.Factory.StartNew(()=>ReadBounded(error,256),TaskCreationOptions.LongRunning);
                    Require(ResumeThread(pi.Thread)==1,"resume");
                    var clock=Stopwatch.StartNew();int budget=5000;
                    uint wait=WaitForSingleObject(pi.Process,(uint)budget);
                    if(wait==WAIT_TIMEOUT) {
                        Require(TerminateJobObject(job,TimeoutExit),"terminate own job");
                        Require(Exited(pi.Process)==TimeoutExit&&Empty(job),"verified timeout cleanup");
                        Require(Task.WaitAll(new Task[]{stdout,stderr},5000),"timeout pipe EOF");
                        Require(!stdout.Result.Overflow&&!stderr.Result.Overflow&&stderr.Result.Bytes.Length==0&&Encoding.ASCII.GetString(stdout.Result.Bytes)=="X5JBR1|","native read milestone and partial frame");
                        return "PROCESS_TIMEOUT_HOLD";
                    }
                    Require(wait==WAIT_OBJECT_0,"process wait");
                    uint code=Exited(pi.Process);Require(Empty(job),"empty job");
                    Require(Task.WaitAll(new Task[]{stdout,stderr},Math.Max(0,budget-(int)clock.ElapsedMilliseconds)),"pipe EOF");
                    return Evaluate(stdout.Result,stderr.Result,code);
                } finally {
                    if(job!=IntPtr.Zero){TerminateJobObject(job,99);CloseHandle(job);}
                    if(pi.Process!=IntPtr.Zero){WaitForSingleObject(pi.Process,5000);CloseHandle(pi.Process);}
                    if(pi.Thread!=IntPtr.Zero)CloseHandle(pi.Thread);
                    if(initialized)DeleteProcThreadAttributeList(attrs);
                    if(attrs!=IntPtr.Zero)Marshal.FreeHGlobal(attrs);
                    if(slots!=IntPtr.Zero)Marshal.FreeHGlobal(slots);
                    if(jobSlot!=IntPtr.Zero)Marshal.FreeHGlobal(jobSlot);
                }
            }
        }
        static int Main(string[] args) {
            if(args.Length!=0)return 2;
            try {
                Require(Size(typeof(StartupEx))==(IntPtr.Size==8?112u:72u),"STARTUPINFOEX ABI");
                Require(Size(typeof(ExtendedLimit))==(IntPtr.Size==8?144u:112u),"JOB limits ABI");
                Require(Size(typeof(Accounting))==48,"JOB accounting ABI");
                Console.WriteLine(Run());return 0;
            }catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}
        }
    }
}
