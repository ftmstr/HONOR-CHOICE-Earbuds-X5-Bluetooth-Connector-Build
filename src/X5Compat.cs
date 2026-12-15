using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace X5Compat {
    internal static partial class Native {
        [StructLayout(LayoutKind.Sequential)] internal struct SystemTime { public ushort Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds; }
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] internal struct Device {
            public uint Size; public ulong Address; public uint Class; public int Connected, Remembered, Authenticated;
            public SystemTime LastSeen, LastUsed;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst=248)] public string Name;
            public static Device New() { return new Device { Size=(uint)Marshal.SizeOf(typeof(Device)), Name="" }; }
        }
        [StructLayout(LayoutKind.Sequential)] internal struct Search {
            public uint Size; public int Authenticated, Remembered, Unknown, Connected, Inquiry; public byte Timeout; public IntPtr Radio;
            public static Search New() { return new Search { Size=(uint)Marshal.SizeOf(typeof(Search)), Authenticated=1, Remembered=1, Unknown=1, Connected=1, Inquiry=1, Timeout=8 }; }
        }
        [StructLayout(LayoutKind.Sequential)] internal struct RadioSearch { public uint Size; }
        const string Bt="bthprops.cpl";
        [DllImport(Bt, ExactSpelling=true, SetLastError=true)] static extern IntPtr BluetoothFindFirstDevice(ref Search search, ref Device device);
        [DllImport(Bt, ExactSpelling=true, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool BluetoothFindNextDevice(IntPtr h, ref Device device);
        [DllImport(Bt, ExactSpelling=true, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool BluetoothFindDeviceClose(IntPtr h);
        [DllImport(Bt, ExactSpelling=true, SetLastError=true)] static extern IntPtr BluetoothFindFirstRadio(ref RadioSearch search, out IntPtr radio);
        [DllImport(Bt, ExactSpelling=true, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool BluetoothFindNextRadio(IntPtr h, out IntPtr radio);
        [DllImport(Bt, ExactSpelling=true, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool BluetoothFindRadioClose(IntPtr h);
        [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] static extern bool CloseHandle(IntPtr h);
        [DllImport(Bt, ExactSpelling=true)] static extern uint BluetoothAuthenticateDeviceEx(IntPtr parent, IntPtr radio, ref Device device, IntPtr oob, uint requirement);
        [DllImport(Bt, ExactSpelling=true)] static extern uint BluetoothGetDeviceInfo(IntPtr radio, ref Device device);
        [DllImport(Bt, ExactSpelling=true)] static extern uint BluetoothEnumerateInstalledServices(IntPtr radio, ref Device device, ref uint count, IntPtr services);
        [DllImport(Bt, ExactSpelling=true)] static extern uint BluetoothSetServiceState(IntPtr radio, ref Device device, ref Guid service, uint flags);
        internal static readonly Guid Stereo = new Guid("0000110b-0000-1000-8000-00805f9b34fb");
        internal static readonly Guid HandsFree = new Guid("0000111e-0000-1000-8000-00805f9b34fb");
        internal static bool Match(string name) {
            // Restrict all state-changing actions to the selected X5. Reject X5s/X50/X5 Pro.
            return Regex.IsMatch((name ?? "").Trim(), @"^HONOR[\s_-]+CHOICE[\s_-]+EARBUDS[\s_-]+X5$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }
        internal static string Code(uint n) { return n + " / " + new Win32Exception(unchecked((int)n)).Message; }
        internal static bool RadioPresent(out int error) {
            RadioSearch s=new RadioSearch { Size=(uint)Marshal.SizeOf(typeof(RadioSearch)) }; IntPtr radio;
            IntPtr h=BluetoothFindFirstRadio(ref s,out radio); error=h==IntPtr.Zero?Marshal.GetLastWin32Error():0;
            if(h==IntPtr.Zero) return false;
            try { return radio!=IntPtr.Zero; } finally { if(radio!=IntPtr.Zero) CloseHandle(radio); BluetoothFindRadioClose(h); }
        }
        internal static List<Device> Scan() {
            Search s=Search.New(); Device d=Device.New(); var found=new List<Device>(); var ids=new HashSet<ulong>();
            IntPtr h=BluetoothFindFirstDevice(ref s,ref d);
            if(h==IntPtr.Zero) { int e=Marshal.GetLastWin32Error(); if(e==259 || e==1168) return found; throw new Win32Exception(e); }
            try { while(true) { if(d.Address!=0 && Match(d.Name) && ids.Add(d.Address)) found.Add(d); d=Device.New();
                if(!BluetoothFindNextDevice(h,ref d)) { int e=Marshal.GetLastWin32Error(); if(e!=259) throw new Win32Exception(e); break; } }
            } finally { BluetoothFindDeviceClose(h); } return found;
        }
        static void Guard(Device d) { if(d.Address==0 || !Match(d.Name)) throw new InvalidOperationException("Hedef X5 doğrulanmadı."); }
        // The documented GetDeviceInfo and SetServiceState contracts require a local radio handle.
        static T WithRadio<T>(Device d, Func<IntPtr,Device,T> action) {
            Guard(d); var handles=new List<IntPtr>(); var matches=new List<KeyValuePair<IntPtr,Device>>();
            RadioSearch s=new RadioSearch { Size=(uint)Marshal.SizeOf(typeof(RadioSearch)) }; IntPtr radio;
            IntPtr h=BluetoothFindFirstRadio(ref s,out radio);
            if(h==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                while(true) {
                    if(radio!=IntPtr.Zero) {
                        handles.Add(radio); Device fresh=Device.New(); fresh.Address=d.Address;
                        uint n=BluetoothGetDeviceInfo(radio,ref fresh);
                        if(n==0 && fresh.Address==d.Address && Match(fresh.Name)) matches.Add(new KeyValuePair<IntPtr,Device>(radio,fresh));
                    }
                    if(!BluetoothFindNextRadio(h,out radio)) { int e=Marshal.GetLastWin32Error(); if(e!=259) throw new Win32Exception(e); break; }
                }
                if(matches.Count!=1) throw new InvalidOperationException("Hedefi tanıyan radyo sayısı: "+matches.Count+". Tek Bluetooth adaptörüyle tekrar tarayın.");
                return action(matches[0].Key,matches[0].Value);
            } finally { foreach(IntPtr r in handles) CloseHandle(r); BluetoothFindRadioClose(h); }
        }
        internal static Device Refresh(Device d) { return WithRadio(d,(r,fresh)=>fresh); }
        internal static string Pair(Device d) {
            d=Refresh(d); if(d.Authenticated!=0) return "Cihaz zaten eşleştirilmiş.";
            // No PIN/OOB data, no auto-accept callback, no explicit downgrade. Native Windows wizard.
            uint n=WithRadio(d,(r,fresh)=>BluetoothAuthenticateDeviceEx(IntPtr.Zero,r,ref fresh,IntPtr.Zero,0xff));
            string result="Eşleştirme API: "+Code(n);
            try { d=Refresh(d); result+="\r\nEşleştirme durumu: "+(d.Authenticated!=0?"EŞLEŞTİRİLMİŞ":"DOĞRULANMADI"); } catch(Exception ex) { result+="\r\nDurum okunamadı: "+ex.Message; }
            return result;
        }
        internal static List<Guid> Services(Device d) {
            return WithRadio(d,(radio,fresh)=>ReadServices(radio,fresh));
        }
        static List<Guid> ReadServices(IntPtr radio, Device d) {
            uint count=0; uint n=BluetoothEnumerateInstalledServices(radio,ref d,ref count,IntPtr.Zero);
            if(n!=0 && n!=234) throw new Win32Exception((int)n);
            if(count==0) { if(n==234) throw new InvalidOperationException("Profil sayısı tutarsız."); return new List<Guid>(); }
            for(int attempt=0;attempt<3;attempt++) {
                if(count>256) throw new InvalidOperationException("Beklenmeyen profil sayısı.");
                uint capacity=count; IntPtr p=Marshal.AllocHGlobal(checked((int)capacity*16));
                try { n=BluetoothEnumerateInstalledServices(radio,ref d,ref count,p);
                    if(n==234) { if(count<=capacity) count=capacity*2; continue; }
                    if(n!=0) throw new Win32Exception((int)n);
                    if(count>capacity) throw new InvalidOperationException("Profil tamponu tutarsız.");
                    var list=new List<Guid>(); for(int i=0;i<(int)count;i++) list.Add((Guid)Marshal.PtrToStructure(IntPtr.Add(p,i*16),typeof(Guid))); return list;
                } finally { Marshal.FreeHGlobal(p); }
            } throw new InvalidOperationException("Profil listesi değişiyor; yeniden deneyin.");
        }
        internal static string Inspect(Device d) {
            d=Refresh(d); var text=new StringBuilder(); text.AppendLine("Eşleşmiş: "+(d.Authenticated!=0?"Evet":"Hayır")); text.AppendLine("Bluetooth bağlı: "+(d.Connected!=0?"Evet":"Hayır"));
            text.AppendLine("Cihaz sınıfı: 0x"+d.Class.ToString("X6"));
            try { var list=Services(d); text.AppendLine("Etkin Windows hizmet sayısı: "+list.Count); text.AppendLine("A2DP Sink kaydı: "+(list.Contains(Stereo)?"Var":"Görülmedi")); text.AppendLine("HFP kaydı: "+(list.Contains(HandsFree)?"Var":"Görülmedi")); foreach(Guid g in list) text.AppendLine(g.ToString()); }
            catch(Exception e) { text.AppendLine("Profil sorgusu başarısız: "+e.Message); }
            text.AppendLine("Not: Hizmet kaydı, ses uç noktasının çalıştığını veya kulaklığın ses verdiğini kanıtlamaz."); return text.ToString();
        }

    }
    internal sealed class MainForm:Form {
        readonly ListBox devices=new ListBox(); readonly TextBox output=new TextBox(); readonly FlowLayoutPanel actions=new FlowLayoutPanel();
        readonly Button repair=new Button(), deep=new Button(), radios=new Button(), recover=new Button(), reconnect=new Button(), reconcile=new Button();
        readonly Button autoButton=new Button(), wasapi=new Button(), render=new Button(), capture=new Button(), battery=new Button(), media=new Button();
        AudioProbe.NoticeWatcher notices; int noticeStatus;
        readonly System.Windows.Forms.Timer autoTimer=new System.Windows.Forms.Timer();
        readonly AutoArm autoArm=new AutoArm(); readonly Stopwatch autoClock=Stopwatch.StartNew();
        readonly Button scan=new Button(), pair=new Button(), inspect=new Button(), save=new Button();
        readonly List<Native.Device> records=new List<Native.Device>(); bool busy;
        public MainForm() {
            Text="X5 Windows Compatibility | v0.7.0"; MinimumSize=new Size(700,510); Size=new Size(850,650); StartPosition=FormStartPosition.CenterScreen; Font=new Font("Segoe UI",10);
            var root=new TableLayoutPanel { Dock=DockStyle.Fill, Padding=new Padding(16), ColumnCount=1, RowCount=5 }; root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); root.RowStyles.Add(new RowStyle(SizeType.Absolute,105)); root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); root.RowStyles.Add(new RowStyle(SizeType.Percent,100)); Controls.Add(root);
            root.Controls.Add(new Label { Text="HONOR CHOICE Earbuds X5", Font=new Font("Segoe UI",19,FontStyle.Bold), AutoSize=true, ForeColor=Color.FromArgb(23,75,140) },0,0);
            root.Controls.Add(new Label { Text="Windows Bluetooth keşfi, eşleştirme ve profil tanılama • Deneysel sürüm\nTelefonun Bluetooth'unu geçici kapatın; kulaklığı eşleştirme moduna alın.", AutoSize=true, Padding=new Padding(0,8,0,8) },0,1);
            devices.Dock=DockStyle.Fill; devices.SelectedIndexChanged+=(s,e)=>{Disarm();UpdateButtons();}; root.Controls.Add(devices,0,2);
            actions.Dock=DockStyle.Fill; actions.AutoSize=true; actions.WrapContents=true; root.Controls.Add(actions,0,3);
            Add(scan,"X5 ara",async ()=>await Scan()); Add(pair,"Eşleştir",async ()=>await Selected(d=>Isolated.Run("pair",d.Address,120000))); Add(inspect,"Durumu incele",async ()=>await Selected(d=>Isolated.Run("inspect",d.Address,30000))); 
            Add(radios,"Adaptörler",async ()=>await Run(()=>Isolated.Run("radio",0,20000))); Add(deep,"Derin tanılama",async ()=>await Selected(d=>Isolated.Run("report",d.Address,120000))); Add(repair,"Güvenli otomatik onarım",async ()=>await Repair());
            Add(recover,"Bağlantıyı kurtar",async ()=>await Selected(d=>Isolated.Run("recover",d.Address,90000))); Add(reconnect,"Ses bağlantısı iste",async ()=>await Reconnect()); Add(reconcile,"Bekleyen işlemi incele",async ()=>await Selected(d=>Isolated.Run("reconcile",d.Address,30000))); Add(autoButton,"Otomatik bağlantı: kapalı",ToggleAuto); Add(wasapi,"WASAPI çıkış testi",async ()=>await Selected(d=>Isolated.Run("wasapi",d.Address,30000))); Add(render,"Sessiz akış testi",async ()=>await Selected(d=>Isolated.Run("render",d.Address,30000))); Add(capture,"Mikrofon tampon testi",async ()=>{Disarm();if(MessageBox.Show("1,5 saniyelik mikrofon tampon testi. Ses verisi okunup kaydedilmez; yalnız paket sayısı. Onaylıyor musunuz?","Mikrofon",MessageBoxButtons.YesNo)==DialogResult.Yes)await Selected(d=>Isolated.Run("capture",d.Address,30000));}); Add(battery,"Pil seviyesi",async ()=>await Selected(d=>Isolated.Run("battery",d.Address,30000))); Add(media,"AVRCP tanı",async ()=>await Selected(d=>Isolated.Run("media",d.Address,90000))); Add(new Button(),"Bluetooth ayarları",()=>OpenSettings("ms-settings:bluetooth")); Add(new Button(),"Ses ayarları",()=>OpenSettings("ms-settings:sound")); Add(new Button(),"Özellik fizibilitesi",()=>Log(AccessoryCapabilities.Report())); Add(save,"Raporu kaydet",Save);
            output.Multiline=true; output.ReadOnly=true; output.ScrollBars=ScrollBars.Vertical; output.Dock=DockStyle.Fill; root.Controls.Add(output,0,4);
            Log("Hazır. Bu uygulama yeni çekirdek sürücüsü yüklemez. Windows: "+Environment.OSVersion.VersionString+"; süreç: "+(IntPtr.Size*8)+" bit"); UpdateButtons();
            autoTimer.Interval=1000; autoTimer.Tick+=async (s,e)=>await AutoTick(); autoTimer.Start();
            Shown+=(s,e)=>{notices=new AudioProbe.NoticeWatcher();};
            FormClosed+=(s,e)=>{if(notices!=null)notices.Stop();autoTimer.Stop();autoTimer.Dispose();};
            FormClosing+=(s,e)=>{ Disarm(); if(busy) { e.Cancel=true; MessageBox.Show("İşlem sürüyor. Windows eşleştirme penceresi açıksa kapatın."); } };
        }
        void Add(Button b,string name,Action action) { b.Text=name; b.AutoSize=true; b.Height=34; b.Margin=new Padding(3,5,3,5); b.Click+=(s,e)=>action(); actions.Controls.Add(b); }
        void Log(string text) { output.AppendText(DateTime.Now.ToString("HH:mm:ss")+"  "+text+Environment.NewLine); }
        void Disarm() { autoArm.Cancel(); autoButton.Text="Otomatik bağlantı: kapalı"; }
        void ToggleAuto() {
            if(autoArm.Armed){Disarm();return;} int i=devices.SelectedIndex;
            if(busy||i<0||i>=records.Count)return;
            if(MessageBox.Show("Seçili X5 için 60 saniye içinde, aygıt değişikliği veya 15 saniyelik bekleme sonrasında en fazla bir bağlantı isteği denenebilir. Eşleştirme veya profil değişikliği yapılmaz. Onaylıyor musunuz?","Otomatik bağlantı",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes)return;
            if(notices!=null)notices.Take(); autoArm.Arm(records[i].Address,autoClock.ElapsedMilliseconds); autoButton.Text="Otomatik bağlantı: açık";
        }
        protected override void WndProc(ref Message m) {
            if(m.Msg==0x219 && m.WParam.ToInt64()==7 && autoArm!=null && autoClock!=null)autoArm.Hint(autoClock.ElapsedMilliseconds);
            base.WndProc(ref m);
        }
        async Task AutoTick() {
            if(notices!=null){if(notices.Take())autoArm.Hint(autoClock.ElapsedMilliseconds);int ns=notices.Status;if(ns!=noticeStatus){noticeStatus=ns;Log(ns==1?"IMMNotificationClient kayıtlı":"Ses bildirimi kullanılamıyor; genel bildirim yedeği");}}
            int i=devices.SelectedIndex; ulong selected=i>=0&&i<records.Count?records[i].Address:0;
            ulong target=autoArm.Take(selected,busy,autoClock.ElapsedMilliseconds);
            if(!autoArm.Armed)autoButton.Text="Otomatik bağlantı: kapalı";
            if(target!=0)await Run(()=>Isolated.Run("auto",target,45000));
        }
        void UpdateButtons() { bool has=!busy && devices.SelectedIndex>=0 && devices.SelectedIndex<records.Count; scan.Enabled=!busy; devices.Enabled=!busy; pair.Enabled=inspect.Enabled=deep.Enabled=repair.Enabled=recover.Enabled=reconnect.Enabled=reconcile.Enabled=has; radios.Enabled=!busy; save.Enabled=!busy; autoButton.Enabled=wasapi.Enabled=render.Enabled=capture.Enabled=battery.Enabled=media.Enabled=has; }
        async Task Run(Func<string> fn) { if(busy)return; Disarm(); busy=true; UpdateButtons(); try { Log(await Task.Run(fn)); } catch(Exception e) { Log("HATA: "+e.GetType().Name+": "+e.Message); } finally { busy=false; UpdateButtons(); } }
        async Task Scan() {
            if(busy)return; Disarm(); devices.Items.Clear(); records.Clear(); busy=true; UpdateButtons(); Log("Klasik Bluetooth taraması başladı.");
            try { var result=await Task.Run(()=>Isolated.Scan());
                records.AddRange(result); for(int i=0;i<records.Count;i++) { var d=records[i]; devices.Items.Add("X5 #"+(i+1)+" • "+d.Name+" • "+(d.Authenticated!=0?"Eşleşmiş":"Eşleşmemiş")+" • "+(d.Connected!=0?"Bağlı":"Bağlı değil")); }
                if(records.Count==1) devices.SelectedIndex=0; Log("X5 ad eşleşmesi: "+records.Count+". Önbellekteki cihazlar da görünebilir. Birden çok sonuç varsa yalnız kendi kulaklığınızı seçin.");
            } catch(Exception e) { Log("TARAMA HATASI: "+e.GetType().Name+": "+e.Message); } finally { busy=false; UpdateButtons(); }
        }
        async Task Selected(Func<Native.Device,string> f) { int i=devices.SelectedIndex; if(busy||i<0||i>=records.Count)return; var d=records[i]; await Run(()=>f(d)); }
        async Task Repair() { if(busy)return; Disarm(); if(MessageBox.Show("Yalnız seçili, eşleşmiş X5 için canlı SDP ile doğrulanan eksik Windows profilleri etkinleştirilebilir. Cihaz kaldırılmaz, hizmetler yeniden başlatılmaz. Devam?", "Kontrollü onarım",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes)return; await Selected(d=>Isolated.Run("repair",d.Address,150000)); }
        async Task Reconnect() { if(busy)return; Disarm(); if(MessageBox.Show("Seçili X5 için Windows ses sürücüsünden tek bağlantı isteği gönderilsin mi?", "Deneysel ses bağlantısı",MessageBoxButtons.YesNo,MessageBoxIcon.Warning)!=DialogResult.Yes)return; await Selected(d=>Isolated.Run("reconnect",d.Address,45000)); }
        void OpenSettings(string uri) { Disarm(); try { Process.Start(new ProcessStartInfo(uri){UseShellExecute=true}); } catch(Exception e) { Log("Ayarlar açılamadı: "+e.Message); } }
        void Save() { Disarm(); using(var d=new SaveFileDialog { FileName="X5_Tani_Raporu.txt", Filter="Metin (*.txt)|*.txt" }) { if(d.ShowDialog()!=DialogResult.OK)return; try { File.WriteAllText(d.FileName,output.Text,new UTF8Encoding(true)); } catch(Exception e) { Log("Rapor kaydedilemedi: "+e.Message); } } }
    }
    internal static class Program {
        [STAThread] static void Main() { Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false); Application.Run(new MainForm()); }
    }
}
