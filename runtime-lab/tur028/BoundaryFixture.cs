using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
namespace X5Compat {
    // Private CI fixture. Fixed children only; no production paths or authorization.
    internal static class BoundaryFixture {
        static byte[] ReadBounded(Stream s, int limit) {
            using(var mem=new MemoryStream()) {
                var buf=new byte[256]; int n;
                while((n=s.Read(buf,0,buf.Length))!=0) {
                    if(mem.Length+n>limit)throw new InvalidDataException("Bound");
                    mem.Write(buf,0,n);
                }
                return mem.ToArray();
            }
        }
        static string RunFixture(string mode, string expected) {
            bool native=mode=="native";
            if(!native && mode!="extra" && mode!="stderr" && mode!="exit" && mode!="large" && mode!="timeout")return "PROCESS_INVALID_HOLD";
            string file=native?Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"X5NativeBridgeFixture.exe"):Assembly.GetExecutingAssembly().Location;
            try {
                // Hold a read-only file reference in this controlled CI directory.
                // This is not a trusted signing root or proof of the mapped image.
                using(var pin=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    string hash; using(var sha=SHA256.Create())hash=BitConverter.ToString(sha.ComputeHash(pin)).Replace("-","");
                    if(!String.Equals(hash,expected,StringComparison.OrdinalIgnoreCase))return "IMAGE_DIGEST_HOLD";
                    var si=new ProcessStartInfo(file,native?"":"child-"+mode){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=AppDomain.CurrentDomain.BaseDirectory};
                    using(var p=new Process{StartInfo=si}) {
                        if(!p.Start())return "PROCESS_INVALID_HOLD";
                        try {
                            var clock=Stopwatch.StartNew(); int budget=mode=="timeout"?1500:15000;
                            var stdout=Task.Factory.StartNew(()=>ReadBounded(p.StandardOutput.BaseStream,2082),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
                            var stderr=Task.Factory.StartNew(()=>ReadBounded(p.StandardError.BaseStream,256),CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
                            if(!p.WaitForExit(Math.Max(0,budget-(int)clock.ElapsedMilliseconds)))return "PROCESS_TIMEOUT_HOLD";
                            if(!Task.WaitAll(new Task[]{stdout,stderr},Math.Max(0,budget-(int)clock.ElapsedMilliseconds)))return "PROCESS_TIMEOUT_HOLD";
                            if(p.ExitCode!=0||stderr.Result.Length!=0)return "PROCESS_INVALID_HOLD";
                            var bytes=stdout.Result;
                            foreach(byte b in bytes)if(b>127)return "PROCESS_INVALID_HOLD";
                            string line=Encoding.ASCII.GetString(bytes);
                            if(line.EndsWith("\r\n",StringComparison.Ordinal))line=line.Substring(0,line.Length-2);
                            else if(line.EndsWith("\n",StringComparison.Ordinal))line=line.Substring(0,line.Length-1);
                            else return "PROCESS_INVALID_HOLD";
                            if(line.IndexOfAny(new[]{'\r','\n'})>=0)return "PROCESS_INVALID_HOLD";
                            return BridgeFixture.ClassifyFrame(line);
                        } finally {
                            // Only the directly launched inert fixture; no arbitrary process targeting.
                            try { if(!p.HasExited){p.Kill();p.WaitForExit(2000);} } catch(InvalidOperationException) { }
                        }
                    }
                }
            } catch(IOException){return "PROCESS_INVALID_HOLD";} catch(AggregateException){return "PROCESS_INVALID_HOLD";} catch(System.ComponentModel.Win32Exception){return "PROCESS_INVALID_HOLD";}
        }
        static int Main(string[] args) {
            if(args.Length!=1)return 2;
            switch(args[0]) {
                case "child-extra":Console.WriteLine("X5JBR1|EMPTY_HOLD|");Console.WriteLine("extra");return 0;
                case "child-stderr":Console.WriteLine("X5JBR1|EMPTY_HOLD|");Console.Error.WriteLine("fixture");return 0;
                case "child-exit":Console.WriteLine("X5JBR1|EMPTY_HOLD|");return 3;
                case "child-large":Console.WriteLine(new string('A',3000));return 0;
                case "child-timeout":Thread.Sleep(10000);return 0;
                case "native":Console.WriteLine(RunFixture("native",Environment.GetEnvironmentVariable("X5_TUR028_NATIVE_HASH")));return 0;
                case "digest":Console.WriteLine(RunFixture("native",new string('0',64)));return 0;
                case "extra":case "stderr":case "exit":case "large":case "timeout":Console.WriteLine(RunFixture(args[0],Environment.GetEnvironmentVariable("X5_TUR028_SELF_HASH")));return 0;
                default:return 2;
            }
        }
    }
}
