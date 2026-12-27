using System;
using System.Drawing;
using System.Net;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal enum PromptScope
    {
        AppOnly = 0,
        IpOnly = 1,
        PortOnly = 2,
        AppAndIp = 3,
        AppAndPort = 4,
        IpAndPort = 5,
        AppIpAndPort = 6
    }

    internal enum PromptDecision
    {
        Dismiss = 0,
        AllowAppAll = 1,
        AllowApp5Mins = 2,
        HardBlockApp = 3,
        ApplyCustom = 4
    }

    internal sealed class LinuxFwPromptForm : Form
    {
        private readonly ComboBox cmbScope, cmbDirection, cmbPort;
        private readonly TextBox txtCustomTarget;
        private readonly Label lblPreview, lblGeo;
        private readonly Button btnDismiss;
        private readonly System.Windows.Forms.Timer? CloseTimer;
        private int RemainingSec = 25;

        public PromptDecision Decision { get; private set; } = PromptDecision.Dismiss;
        public string CustomAction { get; private set; } = "Allow"; // Allow | Block
        public PromptScope SelectedScope { get; private set; } = PromptScope.AppIpAndPort;
        public string SelectedDirection { get; private set; } = "Out";
        public int SelectedPort { get; private set; }
        public string TargetSubjectValue => txtCustomTarget.Text.Trim();

        private readonly string RemoteIp, Protocol, InterfaceName;

        public LinuxFwPromptForm(BlockLogEntry entry, AppConfig cfg, bool manualMode = false)
        {
            RemoteIp = entry.RemoteIP ?? string.Empty;
            Protocol = string.IsNullOrWhiteSpace(entry.Protocol) ? "tcp" : entry.Protocol.ToLowerInvariant();
            InterfaceName = entry.InterfaceName ?? string.Empty;
            SelectedDirection = string.IsNullOrWhiteSpace(entry.Direction) ? "Out" : entry.Direction;
            SelectedPort = entry.TargetRulePort;

            string appDisplay = !string.IsNullOrEmpty(entry.ExePath) ? entry.ExePath
                : (!string.IsNullOrEmpty(entry.ServiceUnit) ? entry.ServiceUnit : entry.ProcessName);
            bool hasApp = !string.IsNullOrEmpty(entry.ExePath) || !string.IsNullOrEmpty(entry.ServiceUnit);

            this.Text = manualMode ? Utils.T("LinuxFW Per-App Rule Builder", "Tạo quy tắc App / IP / Port - LinuxFW") : Utils.T("LinuxFW Alert - Blocked Connection", "LinuxFW - Đã chặn kết nối Linux");
            this.Icon = AppIcons.ShieldRed;
            this.FormBorderStyle = manualMode ? FormBorderStyle.FixedDialog : FormBorderStyle.FixedToolWindow;
            this.MaximizeBox = false; this.MinimizeBox = false;
            this.StartPosition = manualMode ? FormStartPosition.CenterParent : FormStartPosition.Manual;
            this.TopMost = !manualMode;
            this.ClientSize = new Size(570, 392);

            if (!manualMode)
            {
                Rectangle wa = Screen.PrimaryScreen.WorkingArea;
                this.Location = new Point(Math.Max(wa.Left + 8, wa.Right - Width - 14), Math.Max(wa.Top + 8, wa.Bottom - Height - 14));
            }

            string dirStr = string.Equals(SelectedDirection, "In", StringComparison.OrdinalIgnoreCase)
                ? Utils.T("Inbound (IN)", "Chiều Vào (IN)") : Utils.T("Outbound (OUT)", "Chiều Ra (OUT)");

            var lblHeader = new Label { Text = $"{dirStr}: {entry.ProcessName} (PID {entry.PID}) — {Protocol.ToUpperInvariant()}", Font = new Font(this.Font, FontStyle.Bold), Location = new Point(12, 10), Size = new Size(546, 20), AutoEllipsis = true };
            var lblExe = new Label { Text = Utils.T($"App / Unit: {appDisplay}  |  User: {entry.UserName}", $"Ứng dụng: {appDisplay}  |  User: {entry.UserName}"), Location = new Point(12, 32), Size = new Size(546, 18), AutoEllipsis = true };
            var lblCmd = new Label { Text = Utils.T($"Cmd: {(string.IsNullOrEmpty(entry.CommandLine) ? "-" : entry.CommandLine)}", $"Lệnh: {(string.IsNullOrEmpty(entry.CommandLine) ? "-" : entry.CommandLine)}"), Location = new Point(12, 52), Size = new Size(546, 18), AutoEllipsis = true };
            var lblEndp = new Label { Text = Utils.T($"Local: {entry.LocalIP}:{entry.LocalPort}  ->  Remote: {entry.RemoteIP}:{entry.RemotePort}  [{entry.Network}]", $"Nội bộ: {entry.LocalIP}:{entry.LocalPort}  ->  Đích: {entry.RemoteIP}:{entry.RemotePort}  [{entry.Network}]"), Location = new Point(12, 72), Size = new Size(546, 18), AutoEllipsis = true };
            lblGeo = new Label { Text = IPAddress.TryParse(RemoteIp, out _) ? Utils.T("IP Info: looking up GeoIP / rDNS...", "Thông tin IP: đang tra cứu GeoIP / rDNS...") : Utils.T("IP Info: N/A", "Thông tin IP: Không có"), Location = new Point(12, 92), Size = new Size(546, 18), AutoEllipsis = true };

            var btnAllowAll = new Button { Text = Utils.T("Allow App (In && Out)", "Cho phép App (Chiều Vào && Chiều Ra)"), Location = new Point(12, 118), Size = new Size(176, 30), Enabled = hasApp, Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnAllowAll.Click += (_, _) => { Decision = PromptDecision.AllowAppAll; Close(); };
            var btnAllow5 = new Button { Text = Utils.T("Allow 5 mins", "Cho phép 5 phút"), Location = new Point(196, 118), Size = new Size(176, 30), Enabled = hasApp };
            btnAllow5.Click += (_, _) => { Decision = PromptDecision.AllowApp5Mins; Close(); };
            var btnHardBlk = new Button { Text = Utils.T("Hard Block App", "Chặn cứng App"), Location = new Point(380, 118), Size = new Size(178, 30), Enabled = hasApp, Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnHardBlk.Click += (_, _) => { Decision = PromptDecision.HardBlockApp; Close(); };

            var grp = new GroupBox { Text = Utils.T("Granular Rule (1, 2 or 3 conditions: App / IP / Port)", "Tùy chọn quy tắc chi tiết (1, 2 hoặc 3 điều kiện)"), Location = new Point(12, 156), Size = new Size(546, 184) };

            grp.Controls.Add(new Label { Text = Utils.T("App Path / Target:", "Đường dẫn App:"), Location = new Point(12, 26), AutoSize = true });
            txtCustomTarget = new TextBox { Location = new Point(132, 23), Width = 400, Text = !string.IsNullOrEmpty(entry.ExePath) ? entry.ExePath : entry.ServiceUnit };

            grp.Controls.Add(new Label { Text = Utils.T("Scope:", "Phạm vi:"), Location = new Point(12, 57), AutoSize = true });
            cmbScope = new ComboBox { Location = new Point(132, 53), Width = 400, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbScope.Items.AddRange(new object[]
            {
                Utils.T("1. Application Only", "1. Chỉ theo Ứng dụng (App)"),
                Utils.T("2. IP Address Only", "2. Chỉ theo Địa chỉ IP"),
                Utils.T("3. Port Only", "3. Chỉ theo Cổng (Port)"),
                Utils.T("4. Combined: App + IP", "4. Kết hợp 2 ĐK: App + IP"),
                Utils.T("5. Combined: App + Port", "5. Kết hợp 2 ĐK: App + Port"),
                Utils.T("6. Combined: IP + Port", "6. Kết hợp 2 ĐK: IP + Port"),
                Utils.T("7. Combined 3: App + IP + Port (Recommended)", "7. Kết hợp 3 ĐK: App + IP + Port (Khuyên dùng)")
            });
            cmbScope.SelectedIndex = (hasApp && !string.IsNullOrEmpty(RemoteIp) && SelectedPort > 0) ? 6 : (hasApp ? 0 : 5);

            bool dualPorts = entry.LocalPort > 0 && entry.RemotePort > 0 && entry.LocalPort != entry.RemotePort;
            grp.Controls.Add(new Label { Text = Utils.T("Direction:", "Chiều:"), Location = new Point(12, 89), AutoSize = true });
            cmbDirection = new ComboBox { Location = new Point(132, 85), Width = dualPorts ? 205 : 400, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDirection.Items.AddRange(new object[] { Utils.T("Inbound only (IN)", "Chỉ chiều Vào (IN)"), Utils.T("Outbound only (OUT)", "Chỉ chiều Ra (OUT)"), Utils.T("Both (IN && OUT)", "Cả 2 chiều (IN && OUT)") });
            cmbDirection.SelectedIndex = string.Equals(SelectedDirection, "In", StringComparison.OrdinalIgnoreCase) ? 0 : 1;

            var lblPort = new Label { Text = Utils.T("Port:", "Cổng:"), Location = new Point(345, 89), AutoSize = true, Visible = dualPorts };
            cmbPort = new ComboBox { Location = new Point(388, 85), Width = 144, DropDownStyle = ComboBoxStyle.DropDownList, Visible = dualPorts };
            if (dualPorts)
            {
                int pPri = string.Equals(SelectedDirection, "In", StringComparison.OrdinalIgnoreCase) ? entry.LocalPort : entry.RemotePort;
                int pAlt = string.Equals(SelectedDirection, "In", StringComparison.OrdinalIgnoreCase) ? entry.RemotePort : entry.LocalPort;
                cmbPort.Items.Add(pPri); cmbPort.Items.Add(pAlt); cmbPort.SelectedIndex = 0; SelectedPort = pPri;
                cmbPort.SelectedIndexChanged += (_, _) => { if (cmbPort.SelectedItem is int p) { SelectedPort = p; UpdatePreview(); } };
            }

            lblPreview = new Label { Location = new Point(12, 117), Size = new Size(520, 18), AutoEllipsis = true };

            var btnAllow = new Button { Text = Utils.T("ALLOW (Selected)", "CHO PHÉP (Theo lựa chọn)"), Location = new Point(12, 142), Size = new Size(254, 30), Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnAllow.Click += (_, _) => Apply("Allow");
            var btnBlock = new Button { Text = Utils.T("BLOCK (Selected)", "CHẶN (Theo lựa chọn)"), Location = new Point(278, 142), Size = new Size(254, 30), Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnBlock.Click += (_, _) => Apply("Block");
            grp.Controls.AddRange(new Control[] { txtCustomTarget, cmbScope, cmbDirection, lblPort, cmbPort, lblPreview, btnAllow, btnBlock });

            btnDismiss = new Button { Text = manualMode ? Utils.T("Close", "Đóng") : Utils.T($"Dismiss ({RemainingSec}s)", $"Đóng ({RemainingSec}s)"), Location = new Point(428, 350), Size = new Size(130, 30) };
            btnDismiss.Click += (_, _) => { Decision = PromptDecision.Dismiss; Close(); };

            Controls.AddRange(new Control[] { lblHeader, lblExe, lblCmd, lblEndp, lblGeo, btnAllowAll, btnAllow5, btnHardBlk, grp, btnDismiss });

            cmbScope.SelectedIndexChanged += (_, _) => UpdatePreview();
            cmbDirection.SelectedIndexChanged += (_, _) => UpdatePreview();
            txtCustomTarget.TextChanged += (_, _) => UpdatePreview();
            UpdatePreview();

            if (!manualMode)
            {
                CloseTimer = new System.Windows.Forms.Timer { Interval = 1000 };
                CloseTimer.Tick += (_, _) =>
                {
                    if (IsDisposed || Disposing || !IsHandleCreated) { CloseTimer.Stop(); return; }
                    try { if (cmbScope.DroppedDown || cmbDirection.DroppedDown || cmbPort.DroppedDown || ClientRectangle.Contains(PointToClient(Cursor.Position))) return; }
                    catch (ObjectDisposedException) { CloseTimer.Stop(); return; }
                    RemainingSec--;
                    if (RemainingSec <= 0) { Decision = PromptDecision.Dismiss; Close(); }
                    else btnDismiss.Text = Utils.T($"Dismiss ({RemainingSec}s)", $"Đóng ({RemainingSec}s)");
                };
                CloseTimer.Start();
            }
            this.FormClosing += (_, _) => CloseTimer?.Stop();

            if (IPAddress.TryParse(RemoteIp, out var ipObj)) _ = LoadGeoAsync(ipObj);
            Utils.ApplyTheme(this, cfg);
        }

        private async System.Threading.Tasks.Task LoadGeoAsync(IPAddress ip)
        {
            string info = await IpInfoLookupHelper.LookupFormattedIpInfoAsync(ip);
            if (!IsDisposed) try { BeginInvoke((MethodInvoker)(() => { if (!IsDisposed) lblGeo.Text = info.Replace("\r\n", " | ").Replace("\n", " | "); })); } catch { }
        }

        private void UpdatePreview()
        {
            SelectedScope = (PromptScope)Math.Max(0, cmbScope.SelectedIndex);
            SelectedDirection = cmbDirection.SelectedIndex switch { 1 => "Out", 2 => "InOut", _ => "In" };
            string appLbl = string.IsNullOrEmpty(TargetSubjectValue) ? "(none)" : System.IO.Path.GetFileName(TargetSubjectValue);
            lblPreview.Text = $"App: {appLbl} | IP: {(string.IsNullOrEmpty(RemoteIp) ? "*" : RemoteIp)} | Port: {SelectedPort}/{Protocol} | Dir: {SelectedDirection}";
        }

        private void Apply(string action)
        {
            CustomAction = action;
            SelectedScope = (PromptScope)Math.Max(0, cmbScope.SelectedIndex);
            SelectedDirection = cmbDirection.SelectedIndex switch { 1 => "Out", 2 => "InOut", _ => "In" };
            Decision = PromptDecision.ApplyCustom;
            Close();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && CloseTimer != null) { CloseTimer.Stop(); CloseTimer.Dispose(); }
            base.Dispose(disposing);
        }
    }
}
