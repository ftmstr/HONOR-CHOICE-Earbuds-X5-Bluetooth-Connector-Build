using System;
using System.IO;
using System.Text;
using System.Globalization;
using System.Collections.Generic;
using System.Security.AccessControl;
using System.Security.Principal;
namespace X5Compat {
    internal static class Journal {
        // Reuse v03 fence location to prevent bypass on upgrade. No auto deletion for legacy or uncertain mutations.
        internal static string PathFor(ulong address) {
            if(address==0||address>0xffffffffffffUL)throw new ArgumentException("Adres");
            string app=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if(String.IsNullOrEmpty(app))throw new IOException("LocalAppData yok");
            return Path.Combine(app,"X5Compat-v03",address.ToString("X12",CultureInfo.InvariantCulture)+".pending");
        }
        // Native lab bridge: a global pending record is a conservative barrier,
        // not an ownership or success proof. Never clear it automatically.
        internal static string NativePendingPath() {
            return Path.Combine(Path.GetDirectoryName(PathFor(1)),"NativePair-v010.pending");
        }
        internal static bool NativePending() {
            try { File.GetAttributes(NativePendingPath()); return true; }
            catch(FileNotFoundException){return false;} catch(DirectoryNotFoundException){return false;}
        }
        internal static bool NeedsNativeFence(string verb) {
            return verb=="pair"||verb=="repair"||verb=="recover"||verb=="reconnect"||verb=="auto"||verb=="wasapi"||verb=="render"||verb=="capture";
        }
        internal static bool Exists(ulong address) {
            try { File.GetAttributes(PathFor(address)); return true; }
            catch(FileNotFoundException){return false;} catch(DirectoryNotFoundException){return false;}
        }
        // Qualification builds must not write/delete legacy production journals.
        // No observation, ACL snapshot or abandoned mutex authorizes recovery.
        internal static void RequireQualifiedWrite() {
            throw new InvalidOperationException("BLOCKED_UNQUALIFIED_TRANSACTION_PATH");
        }
        // Isolated fixture primitive only: the caller supplies an already controlled
        // directory. Exclusive CREATE_NEW, protected file ACL, retained handle and
        // Flush(true) do not prove safe ancestor traversal or power-loss durability.
        internal static FileStream OpenNewQualificationRecord(string path,byte[] payload) {
            if(payload==null||payload.Length==0||payload.Length>1024)throw new ArgumentException("Record bounds");
            SecurityIdentifier user;
            using(var identity=WindowsIdentity.GetCurrent())user=identity.User;
            if(user==null)throw new InvalidOperationException("Journal identity unavailable");
            var acl=new FileSecurity(); acl.SetOwner(user); acl.SetAccessRuleProtection(true,false);
            acl.AddAccessRule(new FileSystemAccessRule(user,FileSystemRights.FullControl,AccessControlType.Allow));
            var rights=FileSystemRights.ReadData|FileSystemRights.WriteData|FileSystemRights.ReadAttributes|FileSystemRights.ReadPermissions|FileSystemRights.Synchronize;
            var stream=new FileStream(path,FileMode.CreateNew,rights,FileShare.None,4096,FileOptions.WriteThrough,acl);
            try { stream.Write(payload,0,payload.Length); stream.Flush(true); return stream; }
            catch { stream.Dispose(); throw; } // Never delete even an incomplete record.
        }
        internal static void Create(ulong address,string payload) {
            RequireQualifiedWrite();
            string path=PathFor(address); Directory.CreateDirectory(Path.GetDirectoryName(path));
            using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)) { byte[] b=Encoding.UTF8.GetBytes(payload+"|TX="+Guid.NewGuid().ToString("N")); f.Write(b,0,b.Length); f.Flush(true); }
            Note(address,"PENDING_CREATED");
        }
        internal static void Note(ulong address,string stage) {
            RequireQualifiedWrite();
            if(String.IsNullOrEmpty(stage)||stage.Length>64||!System.Text.RegularExpressions.Regex.IsMatch(stage,"^[A-Z0-9_]+$"))throw new ArgumentException("Audit stage");
            string path=PathFor(address)+".audit";
            using(var f=new FileStream(path,FileMode.OpenOrCreate,FileAccess.Write,FileShare.None)) {
                if(f.Length>1048576-256)throw new IOException("Audit sınırı; işlem engellendi");
                f.Seek(0,SeekOrigin.End); byte[] marker; using(var pending=new FileStream(PathFor(address),FileMode.Open,FileAccess.Read,FileShare.Read)) { if(pending.Length==0||pending.Length>1024)throw new IOException("Marker boyutu"); marker=new byte[(int)pending.Length]; int off=0; while(off<marker.Length) { int n=pending.Read(marker,off,marker.Length-off);if(n==0)throw new EndOfStreamException();off+=n; } }
                string digest; using(var sha=System.Security.Cryptography.SHA256.Create())digest=BitConverter.ToString(sha.ComputeHash(marker)).Replace("-","");
                byte[] line=Encoding.UTF8.GetBytes(DateTime.UtcNow.ToString("o",CultureInfo.InvariantCulture)+"|"+digest+"|"+stage+"\n");
                f.Write(line,0,line.Length); f.Flush(true);
            }
        }
        internal static void Complete(ulong address) { RequireQualifiedWrite(); Note(address,"VERIFIED_OBSERVED_BEFORE_DELETE"); File.Delete(PathFor(address)); }
        internal static string LegacyPayload(string s) {
            if(s==null)return null; int i=s.LastIndexOf("|TX=",StringComparison.Ordinal); if(i<0)return s;
            Guid tx; string value=s.Substring(i+4); if(value.Length!=32||!Guid.TryParseExact(value,"N",out tx)||tx==Guid.Empty)return null; return s.Substring(0,i);
        }
        internal static bool ParseReconnect(string s,out Guid g) {
            g=Guid.Empty; s=LegacyPayload(s); if(s==null)return false; string[] p=s.Split('|');
            return p.Length==3&&p[0]=="X5V04"&&p[1]=="RECONNECT"&&Guid.TryParseExact(p[2],"D",out g)&&g!=Guid.Empty&&g!=new Guid("00000000-0000-0000-ffff-ffffffffffff");
        }
        internal static int Mask(List<Guid> services) { return (services.Contains(Native.Stereo)?1:0)|(services.Contains(Native.HandsFree)?2:0); }
        internal static bool ParseRepair(string s,out Guid g,out int before) {
            g=Guid.Empty; before=0; s=LegacyPayload(s); if(s==null)return false; string[] p=s.Split('|');
            return p.Length==4&&p[0]=="X5V04"&&p[1]=="REPAIR"&&Guid.TryParseExact(p[2],"D",out g)&&g!=Guid.Empty&&g!=new Guid("00000000-0000-0000-ffff-ffffffffffff")&&p[3].Length==1&&Int32.TryParse(p[3],NumberStyles.None,CultureInfo.InvariantCulture,out before)&&before>=0&&before<=3;
        }
        internal static int Added(int before,int current) { if(before<0||before>3||current<0||current>3)throw new ArgumentException("Profil maskesi"); return current & ~before; }
        internal static int Missing(int before,int current) { if(before<0||before>3||current<0||current>3)throw new ArgumentException("Profil maskesi"); return before & ~current; }
        internal static string Inspect(Native.Device d) {
            if(!Exists(d.Address))return "NO_PENDING";
            string path=PathFor(d.Address); string s;
            using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) { if(f.Length>1024)return "PENDING: Geçersiz kayıt; değiştirilmedi."; using(var reader=new StreamReader(f, new UTF8Encoding(false,true)))s=reader.ReadToEnd(); }
            Guid g;
            if(ParseReconnect(s,out g))return AudioProbe.Reconcile(d,g);
            int before;
            if(ParseRepair(s,out g,out before)) {
                d=Native.Refresh(d); if(d.Authenticated==0||AudioProbe.TargetContainer(d.Address)!=g)return "PENDING: Hedef kimliği değişti.";
                int current=Mask(Native.Services(d));
                return "PENDING_REPAIR: önce="+before+", şimdi="+current+", eklenen="+Added(before,current)+", kayıp="+Missing(before,current)+". Fark ve audit kaydı tek başına nedensellik kanıtı değildir. Geri alma kararı: BLOCKED_NO_EXCLUSIVE_OWNERSHIP. Otomatik profil devre dışı bırakma ve marker silme yok.";
            }
            return "PENDING: Eski/eksik işlem kaydı. İşlem öncesi sahiplik kanıtı yok; otomatik geri alma veya silme yok.\r\n"+Native.Inspect(d);
        }
    }
}
