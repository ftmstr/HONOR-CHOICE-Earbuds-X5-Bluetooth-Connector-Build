using System;
using System.IO;
using System.Text;
using System.Globalization;
using System.Security.Cryptography;
namespace X5Compat {
 internal static class AuditReview {
  internal static string Digest(byte[] b){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(b)).Replace("-","");}
  internal static bool ValidLine(string line,string digest){
   if(String.IsNullOrEmpty(line)||line.Length>256||digest==null||digest.Length!=64)return false;string[] p=line.Split('|');DateTime t;
   return p.Length==3&&DateTime.TryParseExact(p[0],"o",CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind,out t)&&t.Kind==DateTimeKind.Utc&&String.Equals(p[1],digest,StringComparison.Ordinal)&&System.Text.RegularExpressions.Regex.IsMatch(p[2],"^[A-Z0-9_]{1,64}$");
  }
  static byte[] ReadBounded(string path,int max){using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){if(f.Length<=0||f.Length>max)throw new IOException("Audit boyutu");byte[] b=new byte[(int)f.Length];int off=0;while(off<b.Length){int n=f.Read(b,off,b.Length-off);if(n==0)throw new EndOfStreamException();off+=n;}if(f.ReadByte()!=-1)throw new IOException("Audit değişti");return b;}}
  internal static string Inspect(ulong address){
   try{string path=Journal.PathFor(address);byte[] marker=ReadBounded(path,1024);string digest=Digest(marker);string text=new UTF8Encoding(false,true).GetString(ReadBounded(path+".audit",1048576));if(!text.EndsWith("\n",StringComparison.Ordinal))return "AUDIT_UNKNOWN: eksik satır";
    int matched=0,invalid=0;foreach(string line in text.Substring(0,text.Length-1).Split('\n')){if(line.IndexOf("|"+digest+"|",StringComparison.Ordinal)<0)continue;if(ValidLine(line,digest))matched++;else invalid++;}
    if(Digest(ReadBounded(path,1024))!=digest||invalid!=0||matched==0)return "AUDIT_UNKNOWN: tutarsız veya eksik kayıt";
    return "AUDIT_CORRELATED: "+matched+" satır; yalnız korelasyon, sahiplik/işlem tamamlanması kanıtı değil. Geri alma veya silme yapılmadı.";
   }catch(Exception e){return "AUDIT_UNKNOWN: "+e.GetType().Name;}
  }
 }
}
