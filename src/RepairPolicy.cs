using System;
using System.IO;
using System.Reflection;
namespace X5Compat {
    internal enum RepairAction { Block, Skip, Enable }
    internal static class RepairPolicy {
        // The exact same decision table is tested by the portable test harness.
        internal static RepairAction Decide(bool target,bool paired,bool unique,bool installed,Evidence evidence) {
            string key=(target?"1":"0")+","+(paired?"1":"0")+","+(unique?"1":"0")+","+(installed?"1":"0")+","+evidence;
            using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("X5.RepairPolicy.csv")) {
                if(stream==null)return RepairAction.Block;
                using(var reader=new StreamReader(stream)) { string line; RepairAction action=RepairAction.Block; int matches=0;
                    while((line=reader.ReadLine())!=null) { if(!line.StartsWith(key+",",StringComparison.Ordinal))continue; RepairAction candidate; if(!Enum.TryParse<RepairAction>(line.Substring(key.Length+1),out candidate)||!Enum.IsDefined(typeof(RepairAction),candidate))return RepairAction.Block; action=candidate; matches++; }
                    return matches==1?action:RepairAction.Block;
                }
            }
        }
    }
}
