using System;
using System.Text;
using System.Threading;
namespace X5Compat {
    internal static class Recovery {
        // Bounded, read-only re-discovery. Windows owns the audio transport; SDP is not an audio connect API.
        internal static bool Retry(Evidence state) { return state==Evidence.Present || state==Evidence.Absent; }
        internal static string Run(Native.Device d) {
            var sb=new StringBuilder();
            for(int attempt=0;attempt<3;attempt++) {
                d=Native.Refresh(d);
                if(d.Authenticated==0)return sb+"BLOCKED: Eşleşme yok; otomatik eşleştirme yapılmadı.";
                if(d.Connected!=0)return sb+"BLUETOOTH_CONNECTED_OBSERVED; ses bağlantısı doğrulanmadı.\r\n"+AudioProbe.Report(d.Address);
                var result=Sdp.Query(d.Address,Native.Stereo);
                sb.AppendLine("Deneme "+(attempt+1)+"/3: SDP "+result.State+" | "+result.Detail);
                if(!Retry(result.State))return sb+"UNKNOWN: Yeniden deneme durduruldu; profil değiştirilmedi.";
                Thread.Sleep(1000*(attempt+1));
                d=Native.Refresh(d);
                if(d.Authenticated==0)return sb+"BLOCKED: Eşleşme kayboldu.";
                if(d.Connected!=0)return sb+"BLUETOOTH_CONNECTED_OBSERVED; ses bağlantısı doğrulanmadı.\r\n"+AudioProbe.Report(d.Address);
            }
            return sb+"NOT_CONNECTED: Windows ses bağlantısı kurmadı; zorla bağlantı veya profil döngüsü uygulanmadı.\r\n"+AudioProbe.Report(d.Address);
        }
    }
}
