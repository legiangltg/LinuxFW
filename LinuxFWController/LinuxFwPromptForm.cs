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
        AllowAppIn = 1,
        AllowAppOut = 2,
        AllowApp5MinsDir = 3,
        BlockAppIn = 4,
        BlockAppOut = 5,
        ApplyCustom = 6,
        QuickAllowPortDir = 7,
        QuickAllowIpDir = 8,
        QuickBlockIpBoth = 9,
        DismissAllQueued = 10
    }

    internal sealed class LinuxFwPromptForm : Form
    {
        private readonly ComboBox cmbScope, cmbDirection, cmbPort;
        private readonly TextBox txtCustomTarget;
        private readonly Label lblPreview, lblGeo;
        private readonly Button btnDismiss;
        private readonly CheckBox chkPinPopup;
        private readonly GroupBox grpAdvanced;
        private readonly Button btnToggleAdv;
        private readonly Panel pnlFooter;
        private readonly System.Windows.Forms.Timer? CloseTimer;
        private int RemainingSec = 25;
        private bool AdvancedExpanded;

        public PromptDecision Decision { get; private set; } = PromptDecision.Dismiss;
        public string CustomAction { get; private set; } = "Allow"; // Allow | Block
        public PromptScope SelectedScope { get; private set; } = PromptScope.AppIpAndPort;
        public string SelectedDirection { get; private set; } = "Out";
        public string EventDirection { get; }
        public int SelectedPort { get; private set; }
        public string TargetSubjectValue => txtCustomTarget.Text.Trim();

        private readonly string RemoteIp, Protocol;

        public LinuxFwPromptForm(BlockLogEntry entry, AppConfig cfg, bool manualMode = false, int queuedOthersCount = 0)
        {
            RemoteIp = entry.RemoteIP ?? string.Empty;
            Protocol = string.IsNullOrWhiteSpace(entry.Protocol) ? "tcp" : entry.Protocol.ToLowerInvariant();
            EventDirection = string.Equals(entry.Direction, "In", StringComparison.OrdinalIgnoreCase) ? "In" : "Out";
            bool isIn = EventDirection == "In";
            SelectedDirection = EventDirection;
            SelectedPort = entry.TargetRulePort;

            string appDisplay = !string.IsNullOrEmpty(entry.ExePath) ? entry.ExePath
                : (!string.IsNullOrEmpty(entry.ServiceUnit) ? entry.ServiceUnit : entry.ProcessName);
            bool hasApp = !string.IsNullOrEmpty(entry.ExePath) || !string.IsNullOrEmpty(entry.ServiceUnit);
            bool dark = Utils.IsDarkModeActive(cfg);

            this.Text = manualMode
                ? (isIn ? Utils.T("Inbound Rule Builder (IN) - LinuxFW", "Tạo quy tắc Chiều Vào (IN) - LinuxFW") : Utils.T("Outbound Rule Builder (OUT) - LinuxFW", "Tạo quy tắc Chiều Ra (OUT) - LinuxFW"))
                : (isIn ? Utils.T("⬇ INBOUND Blocked - LinuxFW Alert", "⬇ ĐÃ CHẶN CHIỀU VÀO (IN) - LinuxFW") : Utils.T("⬆ OUTBOUND Blocked - LinuxFW Alert", "⬆ ĐÃ CHẶN CHIỀU RA (OUT) - LinuxFW"));
            this.Icon = AppIcons.ShieldRed;
            this.FormBorderStyle = manualMode ? FormBorderStyle.FixedDialog : FormBorderStyle.FixedToolWindow;
            this.MaximizeBox = false; this.MinimizeBox = false;
            this.StartPosition = manualMode ? FormStartPosition.CenterParent : FormStartPosition.Manual;
            this.TopMost = !manualMode;
            this.ClientSize = new Size(582, manualMode ? 430 : 244);

            if (!manualMode)
            {
                Rectangle wa = Screen.FromPoint(Cursor.Position).WorkingArea;
                this.Location = new Point(Math.Max(wa.Left + 8, wa.Right - Width - 14), Math.Max(wa.Top + 8, wa.Bottom - Height - 14));
            }

            // Direction-distinct header banner (Amber/Orange for INBOUND, Blue/Teal for OUTBOUND)
            Color bannerBg = isIn
                ? (dark ? Color.FromArgb(148, 72, 14) : Color.FromArgb(255, 232, 200))
                : (dark ? Color.FromArgb(24, 72, 130) : Color.FromArgb(214, 235, 255));
            Color bannerFg = isIn
                ? (dark ? Color.FromArgb(255, 236, 210) : Color.FromArgb(135, 52, 0))
                : (dark ? Color.FromArgb(224, 240, 255) : Color.FromArgb(12, 68, 128));

            var pnlBanner = new Panel { Location = new Point(0, 0), Size = new Size(582, 38), Dock = DockStyle.Top, BackColor = bannerBg };
            var lblHeader = new Label
            {
                Text = isIn
                    ? Utils.T($"⬇  INBOUND (IN): {entry.ProcessName} (PID {entry.PID})  —  {Protocol.ToUpperInvariant()} Port {SelectedPort}",
                              $"⬇  CHIỀU VÀO (IN): {entry.ProcessName} (PID {entry.PID})  —  {Protocol.ToUpperInvariant()} Cổng {SelectedPort}")
                    : Utils.T($"⬆  OUTBOUND (OUT): {entry.ProcessName} (PID {entry.PID})  —  {Protocol.ToUpperInvariant()} Port {SelectedPort}",
                              $"⬆  CHIỀU RA (OUT): {entry.ProcessName} (PID {entry.PID})  —  {Protocol.ToUpperInvariant()} Cổng {SelectedPort}"),
                Font = new Font(this.Font, FontStyle.Bold),
                ForeColor = bannerFg,
                BackColor = Color.Transparent,
                Location = new Point(12, 9),
                Size = new Size(558, 20),
                AutoEllipsis = true
            };
            pnlBanner.Controls.Add(lblHeader);

            var lblExe = new Label { Text = Utils.T($"App / Unit: {appDisplay}  |  User: {entry.UserName}", $"Ứng dụng: {appDisplay}  |  User: {entry.UserName}"), Location = new Point(12, 46), Size = new Size(558, 18), AutoEllipsis = true };
            var lblCmd = new Label { Text = Utils.T($"Cmd: {(string.IsNullOrEmpty(entry.CommandLine) ? "-" : entry.CommandLine)}", $"Lệnh: {(string.IsNullOrEmpty(entry.CommandLine) ? "-" : entry.CommandLine)}"), Location = new Point(12, 66), Size = new Size(558, 18), AutoEllipsis = true };
            var lblEndp = new Label
            {
                Text = isIn
                    ? Utils.T($"From (Remote): {entry.RemoteIP}:{entry.RemotePort}  ──▶  Server (Local): {entry.LocalIP}:{entry.LocalPort}  [{entry.Network}]",
                              $"Từ ngoài (Remote): {entry.RemoteIP}:{entry.RemotePort}  ──▶  Máy chủ: {entry.LocalIP}:{entry.LocalPort}  [{entry.Network}]")
                    : Utils.T($"App (Local): {entry.LocalIP}:{entry.LocalPort}  ──▶  Target (Remote): {entry.RemoteIP}:{entry.RemotePort}  [{entry.Network}]",
                              $"Từ App (Local): {entry.LocalIP}:{entry.LocalPort}  ──▶  Đích ngoài: {entry.RemoteIP}:{entry.RemotePort}  [{entry.Network}]"),
                Location = new Point(12, 86),
                Size = new Size(558, 18),
                AutoEllipsis = true
            };
            lblGeo = new Label { Text = IPAddress.TryParse(RemoteIp, out _) ? Utils.T("IP Info: looking up GeoIP / rDNS...", "Thông tin IP: đang tra cứu GeoIP / rDNS...") : Utils.T("IP Info: N/A", "Thông tin IP: Không có"), Location = new Point(12, 106), Size = new Size(558, 18), AutoEllipsis = true };

            bool hasRemoteIp = IPAddress.TryParse(RemoteIp, out _);
            // Direction-scoped quick action buttons (App shortcuts if Exe/Service known; Port/IP shortcuts when kernel packet has no process path)
            var btnAllowDir = new Button
            {
                Text = hasApp
                    ? (isIn ? Utils.T("⬇ Allow App (IN only)", "⬇ Mở App Chiều Vào (IN)") : Utils.T("⬆ Allow App (OUT only)", "⬆ Mở App Chiều Ra (OUT)"))
                    : (isIn ? Utils.T($"⬇ Allow Port :{SelectedPort} (IN)", $"⬇ Mở Cổng :{SelectedPort} (IN)") : Utils.T($"⬆ Allow Port :{SelectedPort} (OUT)", $"⬆ Mở Cổng :{SelectedPort} (OUT)")),
                Location = new Point(12, 132),
                Size = new Size(182, 32),
                Enabled = hasApp || SelectedPort > 0,
                Image = AppIcons.AddBitmap,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnAllowDir.Click += (_, _) =>
            {
                Decision = hasApp ? (isIn ? PromptDecision.AllowAppIn : PromptDecision.AllowAppOut) : PromptDecision.QuickAllowPortDir;
                Close();
            };

            var btnAllow5 = new Button
            {
                Text = hasApp
                    ? (isIn ? Utils.T("⬇ Allow IN 5 mins", "⬇ Mở Chiều Vào 5 phút") : Utils.T("⬆ Allow OUT 5 mins", "⬆ Mở Chiều Ra 5 phút"))
                    : (isIn ? Utils.T("⬇ Allow Source IP (IN)", "⬇ Mở IP này Chiều Vào") : Utils.T("⬆ Allow Dest IP (OUT)", "⬆ Mở IP này Chiều Ra")),
                Location = new Point(200, 132),
                Size = new Size(182, 32),
                Enabled = hasApp || hasRemoteIp
            };
            btnAllow5.Click += (_, _) =>
            {
                Decision = hasApp ? PromptDecision.AllowApp5MinsDir : PromptDecision.QuickAllowIpDir;
                Close();
            };

            var btnBlockDir = new Button
            {
                Text = hasApp
                    ? (isIn ? Utils.T("⬇ Block App (IN only)", "⬇ Chặn App Chiều Vào (IN)") : Utils.T("⬆ Block App (OUT only)", "⬆ Chặn App Chiều Ra (OUT)"))
                    : Utils.T("Block IP (IN && OUT)", "Chặn IP này (Vào && Ra)"),
                Location = new Point(388, 132),
                Size = new Size(182, 32),
                Enabled = hasApp || hasRemoteIp,
                Image = AppIcons.RemoveBitmap,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnBlockDir.Click += (_, _) =>
            {
                Decision = hasApp ? (isIn ? PromptDecision.BlockAppIn : PromptDecision.BlockAppOut) : PromptDecision.QuickBlockIpBoth;
                Close();
            };

            grpAdvanced = new GroupBox
            {
                Text = isIn
                    ? Utils.T("Granular Inbound Rule (App / Source IP / Local Port)", "Quy tắc chi tiết Chiều Vào (App / IP nguồn / Cổng đích)")
                    : Utils.T("Granular Outbound Rule (App / Dest IP / Dest Port)", "Quy tắc chi tiết Chiều Ra (App / IP đích / Cổng đích)"),
                Location = new Point(12, 174),
                Size = new Size(558, 200),
                Visible = manualMode
            };
            AdvancedExpanded = manualMode;
            var grp = grpAdvanced;

            grp.Controls.Add(new Label { Text = Utils.T("App Path / Target:", "Đường dẫn App:"), Location = new Point(12, 26), AutoSize = true });
            txtCustomTarget = new TextBox { Location = new Point(136, 23), Width = 408, Text = !string.IsNullOrEmpty(entry.ExePath) ? entry.ExePath : entry.ServiceUnit };

            grp.Controls.Add(new Label { Text = Utils.T("Scope:", "Phạm vi:"), Location = new Point(12, 57), AutoSize = true });
            cmbScope = new ComboBox { Location = new Point(136, 53), Width = 408, DropDownStyle = ComboBoxStyle.DropDownList };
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
            grp.Controls.Add(new Label { Text = Utils.T("Direction:", "Áp dụng cho chiều:"), Location = new Point(12, 89), AutoSize = true });
            cmbDirection = new ComboBox { Location = new Point(136, 85), Width = dualPorts ? 210 : 408, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDirection.Items.AddRange(new object[]
            {
                Utils.T("⬇ Inbound only (IN)", "⬇ Chỉ Chiều Vào (IN)"),
                Utils.T("⬆ Outbound only (OUT)", "⬆ Chỉ Chiều Ra (OUT)"),
                Utils.T("⇅ Both (IN && OUT)", "⇅ Cả 2 chiều (IN && OUT)")
            });
            cmbDirection.SelectedIndex = isIn ? 0 : 1;

            var lblPort = new Label { Text = Utils.T("Port:", "Cổng:"), Location = new Point(352, 89), AutoSize = true, Visible = dualPorts };
            cmbPort = new ComboBox { Location = new Point(396, 85), Width = 148, DropDownStyle = ComboBoxStyle.DropDownList, Visible = dualPorts };
            if (dualPorts)
            {
                int pPri = isIn ? entry.LocalPort : entry.RemotePort;
                int pAlt = isIn ? entry.RemotePort : entry.LocalPort;
                cmbPort.Items.Add(pPri); cmbPort.Items.Add(pAlt); cmbPort.SelectedIndex = 0; SelectedPort = pPri;
                cmbPort.SelectedIndexChanged += (_, _) => { if (cmbPort.SelectedItem is int p) { SelectedPort = p; UpdatePreview(); } };
            }

            lblPreview = new Label { Location = new Point(12, 120), Size = new Size(532, 18), AutoEllipsis = true };

            var btnAllow = new Button { Text = Utils.T("ALLOW (Selected)", "CHO PHÉP (Theo chiều & ĐK chọn)"), Location = new Point(12, 148), Size = new Size(260, 34), Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnAllow.Click += (_, _) => Apply("Allow");
            var btnBlock = new Button { Text = Utils.T("BLOCK (Selected)", "CHẶN (Theo chiều & ĐK chọn)"), Location = new Point(284, 148), Size = new Size(260, 34), Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnBlock.Click += (_, _) => Apply("Block");
            grp.Controls.AddRange(new Control[] { txtCustomTarget, cmbScope, cmbDirection, lblPort, cmbPort, lblPreview, btnAllow, btnBlock });

            pnlFooter = new Panel { Dock = DockStyle.Bottom, Height = 44 };
            btnToggleAdv = new Button
            {
                Text = manualMode ? Utils.T("Advanced ▲", "Nâng cao ▲") : Utils.T("Advanced (IP/Port) ▼", "Tùy chọn nâng cao (IP/Port) ▼"),
                Location = new Point(12, 7),
                Size = new Size(192, 30),
                Visible = !manualMode
            };
            btnToggleAdv.Click += (_, _) =>
            {
                AdvancedExpanded = !AdvancedExpanded;
                grpAdvanced.Visible = AdvancedExpanded;
                btnToggleAdv.Text = AdvancedExpanded ? Utils.T("Hide Advanced ▲", "Thu gọn nâng cao ▲") : Utils.T("Advanced (IP/Port) ▼", "Tùy chọn nâng cao (IP/Port) ▼");
                this.ClientSize = new Size(582, AdvancedExpanded ? 430 : 244);
            };

            btnDismiss = new Button { Text = manualMode ? Utils.T("Close", "Đóng") : Utils.T($"Dismiss ({RemainingSec}s)", $"Đóng ({RemainingSec}s)"), Location = new Point(438, 7), Size = new Size(132, 30) };
            btnDismiss.Click += (_, _) => { Decision = PromptDecision.Dismiss; Close(); };
            this.CancelButton = btnDismiss;

            Button? btnDismissAll = null;
            if (!manualMode && queuedOthersCount > 0)
            {
                btnDismissAll = new Button
                {
                    Text = Utils.T($"Dismiss All (+{queuedOthersCount})", $"Bỏ qua hết (+{queuedOthersCount})"),
                    Location = new Point(304, 7),
                    Size = new Size(128, 30)
                };
                btnDismissAll.Click += (_, _) => { Decision = PromptDecision.DismissAllQueued; Close(); };
                pnlFooter.Controls.Add(btnDismissAll);
            }

            chkPinPopup = new CheckBox
            {
                Text = Utils.T("Pin", "Giữ"),
                Location = new Point(212, 12),
                AutoSize = true,
                Visible = !manualMode
            };
            chkPinPopup.CheckedChanged += (_, _) =>
            {
                if (!manualMode)
                    btnDismiss.Text = chkPinPopup.Checked
                        ? Utils.T("Dismiss (Paused)", "Đóng (Đang giữ)")
                        : Utils.T($"Dismiss ({RemainingSec}s)", $"Đóng ({RemainingSec}s)");
            };

            pnlFooter.Controls.AddRange(new Control[] { btnToggleAdv, chkPinPopup, btnDismiss });
            Controls.AddRange(new Control[] { pnlBanner, lblExe, lblCmd, lblEndp, lblGeo, btnAllowDir, btnAllow5, btnBlockDir, grp, pnlFooter });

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
                    if (chkPinPopup.Checked) return;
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
            // Re-apply direction banner & allow/block emphasis colors after DarkModeCS theming
            pnlBanner.BackColor = bannerBg;
            lblHeader.BackColor = bannerBg;
            lblHeader.ForeColor = bannerFg;
            Color allowBg = dark ? Color.FromArgb(26, 74, 44) : Color.FromArgb(222, 246, 228);
            Color blockBg = dark ? Color.FromArgb(94, 30, 34) : Color.FromArgb(252, 224, 224);
            btnAllowDir.UseVisualStyleBackColor = false; btnAllowDir.BackColor = allowBg;
            btnAllow.UseVisualStyleBackColor = false; btnAllow.BackColor = allowBg;
            btnBlockDir.UseVisualStyleBackColor = false; btnBlockDir.BackColor = blockBg;
            btnBlock.UseVisualStyleBackColor = false; btnBlock.BackColor = blockBg;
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
            string dirTag = SelectedDirection switch { "In" => "⬇ IN", "Out" => "⬆ OUT", _ => "⇅ IN+OUT" };
            string appLbl = string.IsNullOrEmpty(TargetSubjectValue) ? "(none)" : System.IO.Path.GetFileName(TargetSubjectValue);
            lblPreview.Text = $"[{dirTag}] App: {appLbl} | IP: {(string.IsNullOrEmpty(RemoteIp) ? "*" : RemoteIp)} | Port: {SelectedPort}/{Protocol}";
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
