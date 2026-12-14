using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace X5Compat {
 internal static partial class AudioProbe {
  internal static bool BatteryValue(uint type,uint size,byte value){return type==3&&size==1&&value<=100;}
  // Read-only best effort: documented PKEY on exact classic Bluetooth devnodes, not a GATT or vendor command.
  internal static string Battery(Native.Device d){
   d=Native.Refresh(d);if(d.Authenticated==0)return "UNKNOWN: eşleşme yok";Guid expected=TargetContainer(d.Address);
   string prefix="BTHENUM\\DEV_"+d.Address.ToString("X12")+"\\";uint length;const uint flags=0x100;
   if(CM_Get_Device_ID_List_SizeW(out length,null,flags)!=0||length<2||length>1000000)return "UNKNOWN: PnP listesi";
   IntPtr p=Marshal.AllocHGlobal(checked((int)length*2));var values=new HashSet<byte>();int matches=0,valid=0;
   try{if(CM_Get_Device_ID_ListW(null,p,length,flags)!=0)return "UNKNOWN: PnP sorgusu";
    foreach(string id in Marshal.PtrToStringUni(p,(int)length).Split('\0')){if(!id.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))continue;matches++;uint dev,type,n=16;byte[] container=new byte[16];var ck=ContainerKey;
     if(CM_Locate_DevNodeW(out dev,id,0)!=0||CM_Get_DevNode_PropertyW(dev,ref ck,out type,container,ref n,0)!=0||type!=13||n!=16||new Guid(container)!=expected)return "UNKNOWN: PnP kimliği";
     var key=new Key{Format=new Guid("49CD1F76-5626-4B17-A4E8-18B4AA1A2213"),Id=10};byte[] v=new byte[1];n=1;
     if(CM_Get_DevNode_PropertyW(dev,ref key,out type,v,ref n,0)==0&&BatteryValue(type,n,v[0])){values.Add(v[0]);valid++;}
    }
   }finally{Marshal.FreeHGlobal(p);}
   if(Native.Refresh(d).Authenticated==0||TargetContainer(d.Address)!=expected||matches==0||valid!=matches||values.Count!=1)return "UNKNOWN: tekil pil verisi yok";
   foreach(byte v in values)return "WINDOWS_REPORTED_BATTERY: %"+v+" (önbellek olabilir; sol/sağ/kutu ayrımı yok)";return "UNKNOWN";
  }
  internal static string Media(Native.Device d){
   d=Native.Refresh(d);if(d.Authenticated==0)return "UNKNOWN: eşleşme yok";var s=new StringBuilder();
   foreach(string code in new[]{"110C","110E","110F"}){var r=Sdp.Query(d.Address,new Guid("0000"+code+"-0000-1000-8000-00805f9b34fb"));s.AppendLine("AVRCP "+code+": "+r.State);}
   return s+"Medya komutu gönderilmedi; Windows yerel AVRCP/oynatıcı desteği ve fiziksel düğme testi NOT_RUN.";
  }
 }
}
