using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class MainForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh = new();
        private readonly NotifyIcon Tray;
        private readonly ContextMenuStrip TrayMenu;
        private readonly ComboBox cmbHost;
        private readonly Button btnConnect, btnDisconnect, btnDeployAgent, btnUninstallAgent, btnModeNormal, btnModeLanOnly, btnModeBlockAll, btnModeDisable, btnSnooze, btnSnoozeCancel, btnModeAllowOut, btnLearn;
        private readonly Button btnTileHistory, btnTileSchedules;
        private readonly ToolStripMenuItem trayModeNormal, trayModeLanOnly, trayModeBlockAll, trayModeAllowOut, trayModeLearning, trayModeDisable;
        private readonly ToolStripMenuItem trayRestoreInit, trayImportNative, trayUninstall, trayHistory, traySchedules;
        private readonly Label lblConnBadge, lblServerMeta, lblModeState, lblBandwidth;
        private readonly ProgressBar pbBusy;
        private readonly ToolTip UiTips = new();
        private readonly System.Windows.Forms.Timer BgTimer;
        private Color DefaultModeBtnBackColor = SystemColors.Control;

        private DateTime? SnoozeUntilUtc;
        private string SnoozeRestoreMode = "Normal";
        private DateTime LastLogWatermarkUtc = DateTime.MinValue;
        private readonly HashSet<string> SeenLogIds = new(StringComparer.Ordinal);
        private readonly Queue<string> SeenLogOrder = new();
        private readonly Dictionary<string, DateTime> PromptCooldownUtc = new(StringComparer.OrdinalIgnoreCase);
        private bool PromptOpen, SuppressExit, SubSyncInProgress, AgentInstalled;

        public MainForm(AppConfig cfg)
        {
            Config = cfg;
            this.Text = "LinuxFW Controller (Per-App Linux Firewall over SSH)";
            this.Icon = AppIcons.ShieldGrey;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.ClientSize = new Size(796, 540);
            this.MinimumSize = new Size(720, 520);

            var grpHost = new GroupBox { Text = Utils.T("Linux SSH Host (Ubuntu / Debian / Oracle Linux)", "Máy chủ Linux (Ubuntu / Debian / Oracle Linux)"), Location = new Point(12, 10), Size = new Size(772, 86), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            cmbHost = new ComboBox { Location = new Point(12, 24), Width = 248, DropDownStyle = ComboBoxStyle.DropDownList, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            btnConnect = new Button { Text = Utils.T("Connect", "Kết nối"), Location = new Point(266, 23), Size = new Size(82, 26), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnConnect.Click += async (_, _) => await ConnectActiveHostAsync();
            btnDisconnect = new Button { Text = Utils.T("Disconnect", "Ngắt SSH"), Location = new Point(352, 23), Size = new Size(82, 26), Enabled = false, Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnDisconnect.Click += async (_, _) => await DisconnectHostAsync();
            var btnAddHost = new Button { Text = Utils.T("Add...", "Thêm..."), Location = new Point(438, 23), Size = new Size(68, 26), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnAddHost.Click += (_, _) => AddHost();
            var btnEditHost = new Button { Text = Utils.T("Edit...", "Sửa..."), Location = new Point(510, 23), Size = new Size(68, 26), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnEditHost.Click += (_, _) => EditHost();
            var btnFleet = new Button { Text = Utils.T("Fleet Sync...", "Đa máy chủ..."), Location = new Point(468, 52), Size = new Size(110, 26), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnFleet.Click += (_, _) => ShowFleet();
            btnDeployAgent = new Button { Text = Utils.T("Install / Update linuxfw", "Cài / Cập nhật linuxfw"), Location = new Point(584, 22), Size = new Size(168, 26), Enabled = false, Image = AppIcons.RefreshBitmap, TextImageRelation = TextImageRelation.ImageBeforeText, Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnDeployAgent.Click += async (_, _) => await DeployAgentAsync();
            btnUninstallAgent = new Button { Text = Utils.T("Uninstall linuxfw...", "Gỡ linuxfw..."), Location = new Point(584, 52), Size = new Size(168, 26), Enabled = false, Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText, Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnUninstallAgent.Click += async (_, _) => await UninstallAgentAsync();

            lblConnBadge = new Label { Text = Utils.T("Status: Disconnected", "Trạng thái: Chưa kết nối"), Location = new Point(12, 57), Width = 175, AutoEllipsis = true };
            lblServerMeta = new Label { Text = "", Location = new Point(192, 57), Width = 270, AutoEllipsis = true, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            grpHost.Controls.AddRange(new Control[] { cmbHost, btnConnect, btnDisconnect, btnAddHost, btnEditHost, btnFleet, btnDeployAgent, btnUninstallAgent, lblConnBadge, lblServerMeta });

            var grpMode = new GroupBox { Text = Utils.T("LinuxFW Per-App Mode && Bandwidth", "Chế độ Tường lửa LinuxFW && Băng thông"), Location = new Point(12, 104), Size = new Size(764, 138), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            lblModeState = new Label { Text = Utils.T("LinuxFW: Disconnected", "LinuxFW: Chưa kết nối"), Font = new Font(this.Font, FontStyle.Bold), Location = new Point(14, 24), Size = new Size(476, 20), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };
            lblBandwidth = new Label { Text = "Up: - | Down: -", Location = new Point(496, 24), Size = new Size(254, 20), TextAlign = ContentAlignment.MiddleRight, Anchor = AnchorStyles.Top | AnchorStyles.Right };

            var tlpModeTop = new TableLayoutPanel { Location = new Point(10, 50), Size = new Size(744, 42), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, ColumnCount = 4, RowCount = 1, BackColor = Color.Transparent };
            for (int c = 0; c < 4; c++) tlpModeTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25f));
            tlpModeTop.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            btnModeNormal = new Button { Text = Utils.T("Normal (Per-App)", "Normal (Theo App)"), Dock = DockStyle.Fill, Margin = new Padding(4), AutoEllipsis = true, Image = AppIcons.ShieldGreenBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnModeNormal.Click += async (_, _) => await SwitchModeAsync("Normal");
            btnModeLanOnly = new Button { Text = Utils.T("LAN Only", "Chỉ LAN (Chặn Net)"), Dock = DockStyle.Fill, Margin = new Padding(4), AutoEllipsis = true };
            btnModeLanOnly.Click += async (_, _) => await SwitchModeAsync("LanOnly");
            btnModeBlockAll = new Button { Text = Utils.T("Block All (Keep SSH)", "Chặn tất cả (Giữ SSH)"), Dock = DockStyle.Fill, Margin = new Padding(4), AutoEllipsis = true, Image = AppIcons.ShieldRedBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnModeBlockAll.Click += async (_, _) => await SwitchModeAsync("BlockAll");
            btnModeDisable = new Button { Text = Utils.T("Disable (Restore Native)", "Tắt (Khôi phục UFW/FWD)"), Dock = DockStyle.Fill, Margin = new Padding(4), AutoEllipsis = true };
            btnModeDisable.Click += async (_, _) => await SwitchModeAsync("Disabled");
            tlpModeTop.Controls.Add(btnModeNormal, 0, 0);
            tlpModeTop.Controls.Add(btnModeLanOnly, 1, 0);
            tlpModeTop.Controls.Add(btnModeBlockAll, 2, 0);
            tlpModeTop.Controls.Add(btnModeDisable, 3, 0);

            var tlpModeSub = new TableLayoutPanel { Location = new Point(10, 94), Size = new Size(744, 34), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, ColumnCount = 5, RowCount = 1, BackColor = Color.Transparent };
            tlpModeSub.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 16f));
            tlpModeSub.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 14f));
            tlpModeSub.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33f));
            tlpModeSub.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 21f));
            tlpModeSub.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 16f));
            tlpModeSub.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            btnSnooze = new Button { Text = Utils.T("Snooze ▾", "Tạm tắt ▾"), Dock = DockStyle.Fill, Margin = new Padding(4, 3, 4, 3), AutoEllipsis = true };
            var ctxSnooze = new ContextMenuStrip();
            ctxSnooze.Items.Add(Utils.T("Disable 5 mins (Auto-Restore)", "Tạm tắt 5 phút (Tự bật lại)"), null, async (_, _) => await StartSnoozeAsync(5));
            ctxSnooze.Items.Add(Utils.T("Disable 15 mins (Auto-Restore)", "Tạm tắt 15 phút (Tự bật lại)"), null, async (_, _) => await StartSnoozeAsync(15));
            ctxSnooze.Items.Add(Utils.T("Learning Mode 15 mins", "Chế độ Học (Learning) 15 phút"), null, async (_, _) => await StartSnoozeAsync(15, "Learning"));
            btnSnooze.Click += (_, _) => ctxSnooze.Show(btnSnooze, new Point(0, btnSnooze.Height));
            btnSnoozeCancel = new Button { Text = Utils.T("Cancel Snooze", "Hủy hẹn giờ"), Dock = DockStyle.Fill, Margin = new Padding(4, 3, 4, 3), AutoEllipsis = true, Enabled = false };
            btnSnoozeCancel.Click += async (_, _) => { SnoozeUntilUtc = null; btnSnoozeCancel.Enabled = false; await SwitchModeAsync(SnoozeRestoreMode); };
            btnModeAllowOut = new Button { Text = Utils.T("Allow Out & Block In", "Mở chiều ra & chặn chiều vào"), Dock = DockStyle.Fill, Margin = new Padding(4, 3, 4, 3), AutoEllipsis = true };
            btnModeAllowOut.Click += async (_, _) => await SwitchModeAsync("AllowOutgoing");
            btnLearn = new Button { Text = Utils.T("Learning Mode", "Chế độ Học App"), Dock = DockStyle.Fill, Margin = new Padding(4, 3, 4, 3), AutoEllipsis = true };
            btnLearn.Click += async (_, _) => await SwitchModeAsync("Learning");
            var btnRefresh = new Button { Text = Utils.T("Refresh", "Làm mới"), Dock = DockStyle.Fill, Margin = new Padding(4, 3, 4, 3), AutoEllipsis = true };
            btnRefresh.Click += async (_, _) => await RefreshDashboardAsync();
            tlpModeSub.Controls.Add(btnSnooze, 0, 0);
            tlpModeSub.Controls.Add(btnSnoozeCancel, 1, 0);
            tlpModeSub.Controls.Add(btnModeAllowOut, 2, 0);
            tlpModeSub.Controls.Add(btnLearn, 3, 0);
            tlpModeSub.Controls.Add(btnRefresh, 4, 0);

            grpMode.Controls.AddRange(new Control[] { lblModeState, lblBandwidth, tlpModeTop, tlpModeSub });

            var grpActions = new GroupBox { Text = Utils.T("Firewalls && Management Consoles", "Quản lý Tường lửa && Bảng điều khiển chức năng"), Location = new Point(12, 250), Size = new Size(772, 248), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            var tlpActions = new TableLayoutPanel { Location = new Point(10, 22), Size = new Size(752, 216), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, ColumnCount = 3, RowCount = 4, BackColor = Color.Transparent };
            for (int c = 0; c < 3; c++) tlpActions.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.333f));
            for (int r = 0; r < 4; r++) tlpActions.RowStyles.Add(new RowStyle(SizeType.Percent, 25f));

            Button MakeTile(string text, EventHandler act) { var b = new Button { Text = text, Dock = DockStyle.Fill, Margin = new Padding(5), AutoEllipsis = true }; b.Click += act; return b; }
            tlpActions.Controls.Add(MakeTile(Utils.T("LinuxFW Manager (Per-App)", "Quản lý LinuxFW (Theo App)"), (_, _) => ShowRulesManager()), 0, 0);
            tlpActions.Controls.Add(MakeTile(Utils.T("UFW Firewall Manager", "Quản lý UFW (Riêng)"), (_, _) => ShowUfwManager()), 1, 0);
            tlpActions.Controls.Add(MakeTile(Utils.T("firewalld Manager", "Quản lý firewalld (Riêng)"), (_, _) => ShowFirewalldManager()), 2, 0);

            tlpActions.Controls.Add(MakeTile(Utils.T("Show Connections (Per-App)", "Xem kết nối (Theo App / PID)"), (_, _) => ShowConnections()), 0, 1);
            btnTileHistory = MakeTile(Utils.T("Blocked History (Per-App)", "Lịch sử chặn (Theo App)"), (_, _) => ShowHistory());
            tlpActions.Controls.Add(btnTileHistory, 1, 1);
            tlpActions.Controls.Add(MakeTile(Utils.T("Traffic && App Statistics", "Thống kê chặn App && Băng thông"), (_, _) => ShowStatistics()), 2, 1);

            btnTileSchedules = MakeTile(Utils.T("Scheduled App Rules", "Lên lịch Chặn / Mở App"), (_, _) => ShowSchedules());
            tlpActions.Controls.Add(btnTileSchedules, 0, 2);
            tlpActions.Controls.Add(MakeTile(Utils.T("Blocklists && URL Feeds", "Soạn Blocklists && URL Feeds"), (_, _) => ShowBlocklists()), 1, 2);
            tlpActions.Controls.Add(MakeTile(Utils.T("Multi-Host Fleet && Sync", "Quản lý Đa máy chủ (Fleet)"), (_, _) => ShowFleet()), 2, 2);

            tlpActions.Controls.Add(MakeTile(Utils.T("Settings...", "Cài đặt..."), (_, _) => ShowSettings()), 0, 3);
            tlpActions.Controls.Add(MakeTile(Utils.T("Minimize to System Tray", "Thu gọn xuống khay hệ thống"), (_, _) => Hide()), 1, 3);
            tlpActions.Controls.Add(MakeTile(Utils.T("Exit LinuxFW Controller", "Thoát hoàn toàn"), async (_, _) => await ExitApplicationAsync()), 2, 3);
            grpActions.Controls.Add(tlpActions);

            var lblFoot = new Label { Text = Utils.T($"Portable Data: {AppPaths.DataPath}", $"Dữ liệu Portable: {AppPaths.DataPath}"), Location = new Point(12, 506), Size = new Size(606, 20), Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };
            pbBusy = new ProgressBar { Location = new Point(624, 507), Size = new Size(160, 16), Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 28, Visible = false, Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            Controls.AddRange(new Control[] { grpHost, grpMode, grpActions, lblFoot, pbBusy });

            TrayMenu = new ContextMenuStrip();
            TrayMenu.Items.Add(Utils.T("Open Dashboard", "Mở Bảng điều khiển"), null, (_, _) => { Show(); WindowState = FormWindowState.Normal; Activate(); });
            TrayMenu.Items.Add(new ToolStripSeparator());
            trayModeNormal = (ToolStripMenuItem)TrayMenu.Items.Add("Mode: Normal", null, async (_, _) => await SwitchModeAsync("Normal"));
            trayModeAllowOut = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Mode: Allow Out & Block In", "Chế độ: Mở chiều ra & chặn chiều vào"), null, async (_, _) => await SwitchModeAsync("AllowOutgoing"));
            trayModeLanOnly = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Mode: LAN Only", "Chế độ: Chỉ LAN (Chặn Net)"), null, async (_, _) => await SwitchModeAsync("LanOnly"));
            trayModeLearning = (ToolStripMenuItem)TrayMenu.Items.Add("Mode: Learning", null, async (_, _) => await SwitchModeAsync("Learning"));
            trayModeBlockAll = (ToolStripMenuItem)TrayMenu.Items.Add("Mode: BlockAll", null, async (_, _) => await SwitchModeAsync("BlockAll"));
            trayModeDisable = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Disable LinuxFW (Restore UFW/firewalld)", "Tắt LinuxFW (Khôi phục UFW/firewalld)"), null, async (_, _) => await SwitchModeAsync("Disabled"));
            trayRestoreInit = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Restore Initial Config (Pre-Session)", "Khôi phục cấu hình ban đầu"), null, async (_, _) => await RestoreInitialAsync());
            trayImportNative = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Import Rules from UFW / firewalld...", "Nhập quy tắc từ UFW / firewalld..."), null, async (_, _) => { if (Ssh.IsConnected) { var msg = await Ssh.ImportNativeRulesAsync(); await RefreshDashboardAsync(); MessageBox.Show(this, msg, "LinuxFW"); } });
            trayUninstall = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Uninstall linuxfw on Linux...", "Gỡ linuxfw khỏi Linux..."), null, async (_, _) => await UninstallAgentAsync());
            TrayMenu.Items.Add(new ToolStripSeparator());
            TrayMenu.Items.Add(Utils.T("LinuxFW Manager...", "Quản lý LinuxFW..."), null, (_, _) => ShowRulesManager());
            TrayMenu.Items.Add(Utils.T("UFW Firewall Manager...", "Quản lý UFW (Riêng)..."), null, (_, _) => ShowUfwManager());
            TrayMenu.Items.Add(Utils.T("firewalld Manager...", "Quản lý firewalld (Riêng)..."), null, (_, _) => ShowFirewalldManager());
            TrayMenu.Items.Add(new ToolStripSeparator());
            TrayMenu.Items.Add(Utils.T("Show Connections...", "Xem kết nối..."), null, (_, _) => ShowConnections());
            trayHistory = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Blocked History...", "Lịch sử chặn..."), null, (_, _) => ShowHistory());
            TrayMenu.Items.Add(Utils.T("Traffic & App Statistics...", "Thống kê chặn App..."), null, (_, _) => ShowStatistics());
            traySchedules = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Scheduled App Rules...", "Lên lịch Chặn / Mở App..."), null, (_, _) => ShowSchedules());
            TrayMenu.Items.Add(Utils.T("Blocklists & URL Feeds...", "Soạn Blocklists & URLs..."), null, (_, _) => ShowBlocklists());
            TrayMenu.Items.Add(Utils.T("Multi-Host Fleet & Sync...", "Quản lý Đa máy chủ..."), null, (_, _) => ShowFleet());
            TrayMenu.Items.Add(Utils.T("Settings...", "Cài đặt..."), null, (_, _) => ShowSettings());
            TrayMenu.Items.Add(Utils.T("Exit", "Thoát"), null, async (_, _) => await ExitApplicationAsync());

            Tray = new NotifyIcon { Icon = AppIcons.ShieldGrey, Visible = true, Text = "LinuxFW Controller (Disconnected)", ContextMenuStrip = TrayMenu };
            Tray.DoubleClick += (_, _) => { Show(); WindowState = FormWindowState.Normal; Activate(); };

            this.FormClosing += (_, e) =>
            {
                if (!SuppressExit && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); return; }
                BgTimer.Stop(); BgTimer.Dispose(); UiTips.Dispose(); Tray.Visible = false; Tray.Dispose(); Ssh.Dispose();
            };

            BgTimer = new System.Windows.Forms.Timer { Interval = 4000 };
            BgTimer.Tick += async (_, _) => await BackgroundTickAsync();
            BgTimer.Start();

            ReloadHosts();
            Utils.ApplyTheme(this, cfg);
            DefaultModeBtnBackColor = btnModeNormal.BackColor;
            UpdateModeControlsState(null);
            this.Shown += async (_, _) =>
            {
                if (Config.AutoConnectLastHostOnStartup && Config.GetActiveHost() != null && !Ssh.IsConnected)
                    await ConnectActiveHostAsync();
            };
        }

        private void SetBusy(bool busy)
        {
            if (IsDisposed || Disposing) return;
            pbBusy.Visible = busy;
            UseWaitCursor = busy;
        }

        private void SetTrayTextSafe(string text)
        {
            string s = (text ?? "LinuxFW Controller").Trim();
            if (s.Length > 63) s = s.Substring(0, 60) + "...";
            Tray.Text = s;
        }

        private void UpdateModeControlsState(HostStatusSnapshot? st)
        {
            bool connected = Ssh.IsConnected && st != null;
            bool hasAgent = connected && Ssh.IsAgentInstalled;

            btnModeNormal.Enabled = connected;
            btnModeDisable.Enabled = connected;
            btnModeLanOnly.Enabled = hasAgent;
            btnModeBlockAll.Enabled = hasAgent;
            btnModeAllowOut.Enabled = hasAgent;
            btnLearn.Enabled = hasAgent;
            btnSnooze.Enabled = hasAgent;
            btnTileHistory.Enabled = !connected || hasAgent;
            btnTileSchedules.Enabled = !connected || hasAgent;

            trayModeNormal.Enabled = connected;
            trayModeDisable.Enabled = connected;
            trayModeLanOnly.Enabled = hasAgent;
            trayModeBlockAll.Enabled = hasAgent;
            trayModeAllowOut.Enabled = hasAgent;
            trayModeLearning.Enabled = hasAgent;
            trayRestoreInit.Enabled = hasAgent;
            trayImportNative.Enabled = hasAgent;
            trayUninstall.Enabled = hasAgent;
            trayHistory.Enabled = !connected || hasAgent;
            traySchedules.Enabled = !connected || hasAgent;
            trayModeNormal.Text = connected && !hasAgent ? btnModeNormal.Text : "Mode: Normal";
            trayModeDisable.Text = connected && !hasAgent ? btnModeDisable.Text : Utils.T("Disable LinuxFW (Restore UFW/firewalld)", "Tắt LinuxFW (Khôi phục UFW/firewalld)");

            string activeMode = connected ? (st!.Mode ?? string.Empty) : string.Empty;
            trayModeNormal.Checked = connected && string.Equals(activeMode, "Normal", StringComparison.OrdinalIgnoreCase);
            trayModeLanOnly.Checked = hasAgent && string.Equals(activeMode, "LanOnly", StringComparison.OrdinalIgnoreCase);
            trayModeBlockAll.Checked = hasAgent && string.Equals(activeMode, "BlockAll", StringComparison.OrdinalIgnoreCase);
            trayModeAllowOut.Checked = hasAgent && string.Equals(activeMode, "AllowOutgoing", StringComparison.OrdinalIgnoreCase);
            trayModeLearning.Checked = hasAgent && string.Equals(activeMode, "Learning", StringComparison.OrdinalIgnoreCase);
            trayModeDisable.Checked = connected && string.Equals(activeMode, "Disabled", StringComparison.OrdinalIgnoreCase);

            bool dark = Utils.IsDarkModeActive(Config);
            void StyleModeBtn(Button b, bool active, Color activeBg)
            {
                b.Font = new Font(this.Font, active ? FontStyle.Bold : FontStyle.Regular);
                if (active)
                {
                    b.UseVisualStyleBackColor = false;
                    b.BackColor = activeBg;
                }
                else if (dark)
                {
                    b.UseVisualStyleBackColor = false;
                    b.BackColor = DefaultModeBtnBackColor;
                }
                else
                {
                    b.BackColor = SystemColors.Control;
                    b.UseVisualStyleBackColor = true;
                }
            }
            Color greenAct = dark ? Color.FromArgb(30, 80, 48) : Color.FromArgb(210, 245, 220);
            Color blueAct = dark ? Color.FromArgb(32, 68, 105) : Color.FromArgb(214, 234, 255);
            Color yellowAct = dark ? Color.FromArgb(95, 76, 25) : Color.FromArgb(255, 244, 200);
            Color redAct = dark ? Color.FromArgb(100, 34, 34) : Color.FromArgb(255, 220, 220);
            Color grayAct = dark ? Color.FromArgb(66, 66, 66) : Color.FromArgb(228, 228, 228);

            StyleModeBtn(btnModeNormal, connected && string.Equals(activeMode, "Normal", StringComparison.OrdinalIgnoreCase), hasAgent ? greenAct : blueAct);
            StyleModeBtn(btnModeLanOnly, hasAgent && string.Equals(activeMode, "LanOnly", StringComparison.OrdinalIgnoreCase), yellowAct);
            StyleModeBtn(btnModeBlockAll, hasAgent && string.Equals(activeMode, "BlockAll", StringComparison.OrdinalIgnoreCase), redAct);
            StyleModeBtn(btnModeAllowOut, hasAgent && string.Equals(activeMode, "AllowOutgoing", StringComparison.OrdinalIgnoreCase), blueAct);
            StyleModeBtn(btnLearn, hasAgent && string.Equals(activeMode, "Learning", StringComparison.OrdinalIgnoreCase), blueAct);
            StyleModeBtn(btnModeDisable, connected && string.Equals(activeMode, "Disabled", StringComparison.OrdinalIgnoreCase), grayAct);
        }

        private void ReloadHosts()
        {
            cmbHost.Items.Clear();
            foreach (var h in Config.Hosts) cmbHost.Items.Add(h);
            var act = Config.GetActiveHost();
            if (act != null) cmbHost.SelectedIndex = Math.Max(0, Config.Hosts.IndexOf(act));
            cmbHost.SelectedIndexChanged -= CmbHost_Changed;
            cmbHost.SelectedIndexChanged += CmbHost_Changed;
        }

        private void CmbHost_Changed(object? sender, EventArgs e)
        {
            if (cmbHost.SelectedItem is SshHostProfile p) { Config.ActiveHostId = p.Id; AppConfigStore.Save(Config); if (Ssh.IsConnected) DisconnectHost(); }
        }

        private void AddHost() { using var d = new SshProfileForm(new SshHostProfile(), Config); if (d.ShowDialog(this) == DialogResult.OK) { Config.Hosts.Add(d.ResultProfile); Config.ActiveHostId = d.ResultProfile.Id; AppConfigStore.Save(Config); ReloadHosts(); } }
        private void EditHost() { var c = Config.GetActiveHost(); if (c == null) { AddHost(); return; } using var d = new SshProfileForm(c, Config); if (d.ShowDialog(this) == DialogResult.OK) { int i = Config.Hosts.FindIndex(x => x.Id == c.Id); if (i >= 0) Config.Hosts[i] = d.ResultProfile; AppConfigStore.Save(Config); ReloadHosts(); } }

        private async Task<HostStatusSnapshot?> PromptAndSetupNativeFirewallAsync(HostStatusSnapshot? curSt = null, Form? owner = null)
        {
            if (!Ssh.IsConnected || Ssh.IsAgentInstalled) return curSt;
            var st = curSt ?? await Ssh.GetStatusAsync();
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
            if (sshPort < 1 || sshPort > 65535) sshPort = 22;

            if (!st.UfwInstalled && !st.FirewalldInstalled)
            {
                string rec = NativeFirewallHelper.RecommendNativeBackend(st.DistroID);
                string? chosen = PromptChooseNativeFirewallBackend(rec, sshPort, owner ?? this, Config);
                if (string.IsNullOrEmpty(chosen)) return st;

                lblModeState.Text = Utils.T($"Installing & enabling {chosen}...", $"Đang cài đặt và bật {chosen}...");
                await Ssh.InstallAndEnableNativeFirewallAsync(chosen!, sshPort, enableAfterInstall: true);
                await RefreshDashboardAsync();
                if (!IsDisposed && !Disposing)
                    MessageBox.Show(owner ?? this, Utils.T($"{chosen} installed and enabled (SSH port {sshPort} kept open)!", $"Đã cài đặt và bật {chosen} thành công (đã giữ mở cổng SSH {sshPort})!"), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return await Ssh.GetStatusAsync();
            }

            if (!string.Equals(st.Mode, "Normal", StringComparison.OrdinalIgnoreCase))
            {
                if (MessageBox.Show(owner ?? this,
                    Utils.T($"Native firewall ({st.NativeFirewall}) is currently INACTIVE.\n\nEnable it now (will keep SSH port {sshPort}/tcp open)?",
                            $"Tường lửa gốc ({st.NativeFirewall}) hiện đang TẮT.\n\nBật ngay bây giờ (tự động mở sẵn cổng SSH {sshPort}/tcp để tránh mất kết nối)?"),
                    "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    await Ssh.SetModeAsync("Normal");
                    await RefreshDashboardAsync();
                }
                return await Ssh.GetStatusAsync();
            }
            return st;
        }

        internal async Task EnsureOrEnableNativeFirewallFromManagerAsync(Form owner)
        {
            if (!Ssh.IsConnected) return;
            if (Ssh.IsAgentInstalled)
            {
                MessageBox.Show(owner, Utils.T("linuxfw is currently managing the firewall on this server.", "Máy chủ này đang chạy linuxfw quản lý tường lửa."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var st = await Ssh.GetStatusAsync();
            if (!st.UfwInstalled && !st.FirewalldInstalled)
            {
                await PromptAndSetupNativeFirewallAsync(st, owner);
                return;
            }
            if (!string.Equals(st.Mode, "Normal", StringComparison.OrdinalIgnoreCase))
            {
                await PromptAndSetupNativeFirewallAsync(st, owner);
                return;
            }
            MessageBox.Show(owner, Utils.T($"Native firewall ({st.NativeFirewall}) is already installed and ACTIVE.", $"Tường lửa gốc ({st.NativeFirewall}) đã được cài và ĐANG BẬT."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private static string? PromptChooseNativeFirewallBackend(string recommended, int sshPort, Form owner, AppConfig cfg)
        {
            using var f = new Form
            {
                Text = Utils.T("Install Native Firewall (UFW / firewalld)", "Cài đặt Tường lửa gốc (UFW / firewalld)"),
                Icon = AppIcons.ShieldBlue,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(460, 195)
            };
            var lbl = new Label
            {
                Text = Utils.T(
                    $"Neither UFW nor firewalld is installed on this server.\nChoose which firewall to install and enable (SSH port {sshPort}/tcp will be allowed first):",
                    $"Máy chủ chưa cài UFW hoặc firewalld.\nChọn tường lửa để cài đặt và bật ngay (cổng SSH {sshPort}/tcp sẽ được mở trước):"),
                Location = new Point(14, 14),
                Size = new Size(432, 42)
            };
            var rbUfw = new RadioButton
            {
                Text = Utils.T("UFW (Uncomplicated Firewall — recommended for Ubuntu/Debian)", "UFW (Phù hợp nhất cho Ubuntu / Debian)"),
                Location = new Point(18, 66),
                AutoSize = true,
                Checked = recommended == "ufw"
            };
            var rbFwd = new RadioButton
            {
                Text = Utils.T("firewalld (recommended for Oracle Linux / RHEL / CentOS / Rocky)", "firewalld (Phù hợp nhất cho Oracle Linux / RHEL / CentOS / Rocky)"),
                Location = new Point(18, 94),
                AutoSize = true,
                Checked = recommended == "firewalld"
            };
            var btnOk = new Button { Text = Utils.T("Install && Enable", "Cài đặt && Bật"), DialogResult = DialogResult.OK, Location = new Point(220, 142), Size = new Size(125, 32) };
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(353, 142), Size = new Size(92, 32) };
            f.AcceptButton = btnOk;
            f.CancelButton = btnCancel;
            f.Controls.AddRange(new Control[] { lbl, rbUfw, rbFwd, btnOk, btnCancel });
            Utils.ApplyTheme(f, cfg);
            if (f.ShowDialog(owner) != DialogResult.OK) return null;
            return rbFwd.Checked ? "firewalld" : "ufw";
        }

        private async Task ConnectActiveHostAsync()
        {
            var host = Config.GetActiveHost();
            if (host == null) { AddHost(); host = Config.GetActiveHost(); }
            if (host == null) return;

            btnConnect.Enabled = false;
            SetBusy(true);
            lblConnBadge.Text = Utils.T("Connecting SSH...", "Đang kết nối SSH...");
            try
            {
                string prevFp = host.TrustedHostKeyFingerprint;
                string prevJumpFp = host.TrustedJumpHostKeyFingerprint;
                await Ssh.ConnectAsync(host, onHostKeyChanged: (label, exp, act) =>
                {
                    bool trust = false;
                    if (!IsDisposed && !Disposing)
                    {
                        this.Invoke((MethodInvoker)(() =>
                        {
                            trust = MessageBox.Show(this,
                                Utils.T($"WARNING: SSH Host Key changed for {label} (possible MITM attack)!\n\nSaved key: {exp}\nReceived key: {act}\n\nOnly click Yes if you reinstalled/rekeyed this server. Trust new key?",
                                        $"CẢNH BÁO: Khóa SSH của {label} đã thay đổi (có thể bị nghe lén MITM)!\n\nKhóa đã lưu: {exp}\nKhóa hiện tại: {act}\n\nChỉ bấm Yes nếu bạn vừa cài lại OS / đổi SSH key máy chủ. Tin cậy khóa mới?"),
                                "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
                        }));
                    }
                    return trust;
                });
                if (!string.Equals(prevFp, host.TrustedHostKeyFingerprint, StringComparison.Ordinal)
                    || !string.Equals(prevJumpFp, host.TrustedJumpHostKeyFingerprint, StringComparison.Ordinal))
                {
                    AppConfigStore.Save(Config);
                }
                btnDisconnect.Enabled = true; btnDeployAgent.Enabled = true;
                lblConnBadge.Text = Utils.T($"Connected: {host.Host}", $"Đã kết nối: {host.Host}");

                bool installed = await Ssh.IsAgentInstalledAsync();
                btnUninstallAgent.Enabled = installed;
                if (!installed)
                {
                    if (MessageBox.Show(this,
                        Utils.T($"linuxfw daemon is not installed on {host.Host}.\n\nYes = Install linuxfw now (Per-App + UFW/firewalld takeover, keeps SSH port {host.ProtectedSshPort} open)\nNo = Manage native UFW / firewalld directly without installing linuxfw",
                                $"Chưa cài dịch vụ linuxfw trên {host.Host}.\n\nYes = Cài đặt linuxfw ngay (lọc theo App + giữ mở cổng SSH {host.ProtectedSshPort})\nNo = Quản lý trực tiếp UFW / firewalld mà không cần cài linuxfw"),
                        "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                    {
                        await DeployAgentAsync();
                    }
                    else
                    {
                        var nativeSt = await Ssh.GetStatusAsync();
                        if (!nativeSt.UfwInstalled && !nativeSt.FirewalldInstalled)
                        {
                            if (MessageBox.Show(this,
                                Utils.T("Neither UFW nor firewalld is installed on this server yet.\nInstall and enable UFW / firewalld now?",
                                        "Máy chủ này cũng chưa cài UFW hoặc firewalld.\nBạn có muốn cài đặt và bật UFW / firewalld ngay không?"),
                                "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                            {
                                await PromptAndSetupNativeFirewallAsync(nativeSt);
                            }
                        }
                        else if (!string.Equals(nativeSt.Mode, "Normal", StringComparison.OrdinalIgnoreCase))
                        {
                            await PromptAndSetupNativeFirewallAsync(nativeSt);
                        }
                    }
                }

                await Ssh.CaptureInitialSnapshotAsync();
                await RefreshDashboardAsync();
                await InitializeLogWatermarkAsync();
                AgentInstalled = Ssh.IsAgentInstalled;
                if (Config.HistoryRetentionDays > 0) RemoteHistoryStore.PruneOlderThanDays(host.Id, Config.HistoryRetentionDays);
            }
            catch (Exception ex) { lblConnBadge.Text = "Connection failed"; MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); if (!IsDisposed) btnConnect.Enabled = !Ssh.IsConnected; }
        }

        private async Task DeployAgentAsync()
        {
            if (!Ssh.IsConnected) return;
            btnDeployAgent.Enabled = false;
            SetBusy(true);
            lblModeState.Text = Utils.T("Installing linuxfw on Linux...", "Đang cài đặt linuxfw lên Linux...");
            try
            {
                await Ssh.DeployOrUpdateAgentAsync();
                var st = await Ssh.GetStatusAsync();
                var host = Config.GetActiveHost();
                if (host != null && host.ProtectedSshPort != 22)
                {
                    st.Config.ProtectedSshPort = host.ProtectedSshPort;
                    await Ssh.PushServerConfigAsync(st.Config, markMutation: false);
                }
                string defaultHosts = BlocklistSyncHelper.EnsureDefaultHostsCache();
                if (!string.IsNullOrWhiteSpace(defaultHosts) && st.Config.Blocklists.EnableBlocklists && st.Config.Blocklists.EnableHostsBlocklist)
                {
                    string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
                    if (string.IsNullOrWhiteSpace(BlocklistSyncHelper.ExtractCustomBlockSection(remoteEtc)))
                        await Ssh.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, defaultHosts, true));
                }
                btnUninstallAgent.Enabled = true;
                await InitializeLogWatermarkAsync();
                AgentInstalled = true;
                await RefreshDashboardAsync();
                MessageBox.Show(this, Utils.T("linuxfw installed and running!", "Đã cài và bật linuxfw thành công!"), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                lblModeState.Text = Utils.T("Install / update failed", "Cài đặt / cập nhật thất bại");
                MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { SetBusy(false); if (!IsDisposed) btnDeployAgent.Enabled = Ssh.IsConnected; }
        }

        private async Task UninstallAgentAsync()
        {
            if (!Ssh.IsConnected || !EnsureUnlocked()) return;
            if (MessageBox.Show(this, Utils.T("Uninstall linuxfw daemon from this Linux host? (Only removes linuxfw; UFW / firewalld will remain untouched.)", "Gỡ dịch vụ linuxfw khỏi máy chủ Linux này? (Chỉ gỡ linuxfw, giữ nguyên trạng thái UFW / firewalld hiện tại.)"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
            SetBusy(true);
            try
            {
                try
                {
                    string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
                    if (!string.IsNullOrWhiteSpace(BlocklistSyncHelper.ExtractCustomBlockSection(remoteEtc)))
                    {
                        if (MessageBox.Show(this, Utils.T("Also remove LinuxFW domain blocklist entries from /etc/hosts?", "Xóa luôn danh sách chặn tên miền của LinuxFW khỏi /etc/hosts?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                            await Ssh.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, string.Empty, false));
                    }
                }
                catch { }
                await Ssh.UninstallAgentAsync();
                AgentInstalled = false;
                if (IsDisposed || Disposing) return;
                btnUninstallAgent.Enabled = false;
                await RefreshDashboardAsync();
                MessageBox.Show(this, Utils.T("linuxfw uninstalled cleanly (UFW / firewalld was left untouched). Use UFW Manager or firewalld Manager if you want to enable/configure them.", "Đã gỡ xong linuxfw (không can thiệp UFW / firewalld). Bạn có thể mở 'Quản lý UFW' hoặc 'Quản lý firewalld' nếu muốn bật hoặc cấu hình riêng."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { if (!IsDisposed && !Disposing) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); }
        }

        private async Task RefreshDashboardAsync()
        {
            if (!Ssh.IsConnected) return;
            try
            {
                var st = await Ssh.GetStatusAsync();
                await Ssh.SampleBandwidthOnlyAsync();
                if (IsDisposed || Disposing) return;
                if (!Ssh.IsAgentInstalled)
                {
                    int ruleCount = st.Config.LanRules.Count + st.Config.AppExceptions.Sum(x => x.Rules?.Count ?? 0);
                    string nativeText = string.IsNullOrEmpty(st.NativeFirewall) ? Utils.T("None", "Không có") : st.NativeFirewall;
                    lblServerMeta.Text = $"{st.OSPrettyName} | Native: {nativeText}";
                    UiTips.SetToolTip(lblServerMeta, lblServerMeta.Text);
                    if (!st.UfwInstalled && !st.FirewalldInstalled)
                    {
                        btnModeNormal.Text = Utils.T("Install UFW / FWD...", "Cài UFW / FWD...");
                        btnModeDisable.Text = Utils.T("Disable UFW / FWD", "Tắt UFW / FWD");
                        lblModeState.Text = Utils.T("linuxfw / UFW / firewalld not installed", "Chưa cài linuxfw (cũng chưa có UFW / firewalld)");
                        this.Icon = AppIcons.ShieldGrey; Tray.Icon = AppIcons.ShieldGrey;
                    }
                    else
                    {
                        btnModeNormal.Text = Utils.T("Enable UFW / FWD", "Bật UFW / FWD");
                        btnModeDisable.Text = Utils.T("Disable UFW / FWD", "Tắt UFW / FWD");
                        bool active = string.Equals(st.Mode, "Normal", StringComparison.OrdinalIgnoreCase);
                        lblModeState.Text = Utils.T(
                            $"Native ({nativeText}): {(active ? "ACTIVE" : "INACTIVE")} | {ruleCount} Rules (No linuxfw)",
                            $"Chế độ Native ({nativeText}): {(active ? "ĐANG BẬT" : "ĐANG TẮT")} | {ruleCount} quy tắc (Chưa cài linuxfw)");
                        Icon icNative = active ? AppIcons.ShieldBlue : AppIcons.ShieldGrey;
                        this.Icon = icNative; Tray.Icon = icNative;
                    }
                    lblBandwidth.Text = $"Up: {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} | Down: {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}";
                    SetTrayTextSafe($"LinuxFW: {Ssh.CurrentProfile?.Host} ({nativeText}: {(st.Mode == "Normal" ? "ON" : "OFF")})");
                    UpdateModeControlsState(st);
                    return;
                }
                btnModeNormal.Text = Utils.T("Normal (Per-App)", "Normal (Theo App)");
                btnModeDisable.Text = Utils.T("Disable (Restore Native)", "Tắt (Khôi phục UFW/FWD)");
                trayModeNormal.Text = "Mode: Normal";
                trayModeDisable.Text = Utils.T("Disable LinuxFW (Restore UFW/firewalld)", "Tắt LinuxFW (Khôi phục UFW/firewalld)");
                string nativeDesc = string.IsNullOrEmpty(st.NativeFirewall) ? "" : $" | {(st.NativeTakenOver ? "Replaced" : "Native")}: {st.NativeFirewall}";
                lblServerMeta.Text = $"{st.OSPrettyName} ({st.SELinuxMode}) | linuxfw {st.DaemonVersion}{nativeDesc}";
                UiTips.SetToolTip(lblServerMeta, lblServerMeta.Text);
                lblModeState.Text = Utils.T($"LinuxFW: {st.Mode} | NFQ: {(st.NfQueueActive ? "ON" : "OFF")} | {st.AppExceptionsCount} App Rules",
                                            $"LinuxFW: {st.Mode} | NFQUEUE: {(st.NfQueueActive ? "BẬT" : "TẮT")} | {st.AppExceptionsCount} quy tắc App");
                lblBandwidth.Text = $"Up: {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} | Down: {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}";
                Icon ic = st.Mode switch { "Normal" => AppIcons.ShieldGreen, "BlockAll" => AppIcons.ShieldRed, "LanOnly" => AppIcons.ShieldYellow, "Learning" => AppIcons.ShieldBlue, _ => AppIcons.ShieldGrey };
                this.Icon = ic; Tray.Icon = ic;
                SetTrayTextSafe($"LinuxFW: {Ssh.CurrentProfile?.Host} ({st.Mode})");
                UpdateModeControlsState(st);
            }
            catch { }
        }

        internal bool EnsureUnlocked()
        {
            if (!PasswordLock.HasPassword || !PasswordLock.Locked) return true;
            using var d = new PasswordForm(Config);
            return d.ShowDialog(this) == DialogResult.OK && PasswordLock.Unlock(d.EnteredPassword);
        }

        private async Task SwitchModeAsync(string mode)
        {
            if (!Ssh.IsConnected || !EnsureUnlocked()) return;
            try
            {
                if (!Ssh.IsAgentInstalled && string.Equals(mode, "Normal", StringComparison.OrdinalIgnoreCase))
                {
                    await PromptAndSetupNativeFirewallAsync();
                    return;
                }
                await Ssh.SetModeAsync(mode);
                await RefreshDashboardAsync();
            }
            catch (Exception ex) { if (!IsDisposed && !Disposing) MessageBox.Show(this, ex.Message, "LinuxFW Controller"); }
        }

        private async Task StartSnoozeAsync(int mins, string tempMode = "Disabled")
        {
            if (!Ssh.IsConnected || !EnsureUnlocked()) return;
            SnoozeRestoreMode = "Normal";
            await Ssh.SetModeAsync(tempMode);
            SnoozeUntilUtc = DateTime.UtcNow.AddMinutes(mins);
            btnSnoozeCancel.Enabled = true;
            await RefreshDashboardAsync();
        }

        private async Task RestoreInitialAsync()
        {
            if (!Ssh.IsConnected || !EnsureUnlocked()) return;
            await Ssh.RestoreInitialSnapshotAsync();
            await RefreshDashboardAsync();
        }

        private async Task DisconnectHostAsync()
        {
            if (Ssh.IsConnected && Ssh.HasSessionMutations && Ssh.InitialConfigSnapshot != null && Config.ExitBehavior != ExitRestoreBehavior.KeepChanges)
            {
                if (MessageBox.Show(this, Utils.T("Restore initial LinuxFW config before disconnecting?", "Khôi phục lại cấu hình LinuxFW ban đầu trước khi ngắt SSH?"), "LinuxFW", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                    try { await Ssh.RestoreInitialSnapshotAsync(); } catch { }
            }
            DisconnectHost();
        }

        private async Task ExitApplicationAsync()
        {
            if (!Program.RestartOnQuit && Ssh.IsConnected && Ssh.HasSessionMutations && Ssh.InitialConfigSnapshot != null)
            {
                bool restore = Config.ExitBehavior == ExitRestoreBehavior.RestoreOriginalOnExit
                    || (Config.ExitBehavior == ExitRestoreBehavior.AskOnExit && MessageBox.Show(this, Utils.T("Restore initial LinuxFW config before exiting?", "Khôi phục cấu hình LinuxFW ban đầu trước khi thoát?"), "LinuxFW", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes);
                if (restore) try { await Ssh.RestoreInitialSnapshotAsync(); } catch { }
            }
            SuppressExit = true; Close();
        }

        private async Task InitializeLogWatermarkAsync()
        {
            SeenLogIds.Clear();
            SeenLogOrder.Clear();
            PromptCooldownUtc.Clear();
            LastLogWatermarkUtc = DateTime.MinValue;
            var initLogs = await Ssh.GetBlockedLogsAsync(150);
            MarkLogsSeen(initLogs);
            if (initLogs.Count > 0)
                LastLogWatermarkUtc = initLogs.Max(l => l.TimestampUtc);
        }

        private void DisconnectHost()
        {
            AgentInstalled = false;
            LastLogWatermarkUtc = DateTime.MinValue;
            Ssh.Disconnect(); SeenLogIds.Clear(); SeenLogOrder.Clear(); PromptCooldownUtc.Clear();
            btnConnect.Enabled = true; btnDisconnect.Enabled = false; btnDeployAgent.Enabled = false; btnUninstallAgent.Enabled = false;
            lblConnBadge.Text = Utils.T("Status: Disconnected", "Trạng thái: Chưa kết nối");
            lblServerMeta.Text = string.Empty;
            lblModeState.Text = Utils.T("LinuxFW: Disconnected", "LinuxFW: Chưa kết nối");
            lblBandwidth.Text = "Up: - | Down: -";
            btnModeNormal.Text = Utils.T("Normal (Per-App)", "Normal (Theo App)");
            btnModeDisable.Text = Utils.T("Disable (Restore Native)", "Tắt (Khôi phục UFW/FWD)");
            this.Icon = AppIcons.ShieldGrey; Tray.Icon = AppIcons.ShieldGrey;
            SetTrayTextSafe("LinuxFW Controller (Disconnected)");
            UpdateModeControlsState(null);
        }

        private async Task BackgroundTickAsync()
        {
            if (!Ssh.IsConnected || IsDisposed || Disposing) return;
            try
            {
                await Ssh.SampleBandwidthOnlyAsync();
                if (!Ssh.IsConnected || IsDisposed || Disposing) return;
                lblBandwidth.Text = $"Up: {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} | Down: {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}";
                if (!AgentInstalled) return;
                if (SnoozeUntilUtc.HasValue && DateTime.UtcNow >= SnoozeUntilUtc.Value)
                {
                    SnoozeUntilUtc = null; btnSnoozeCancel.Enabled = false;
                    await Ssh.SetModeAsync(SnoozeRestoreMode); await RefreshDashboardAsync();
                }

                var logs = await Ssh.GetBlockedLogsAsync(100);
                if (!SubSyncInProgress && Config.BlocklistSyncHours > 0 && Config.Subscriptions.Any(s => s.Enabled && (DateTime.UtcNow - s.LastUpdatedUtc).TotalHours >= Config.BlocklistSyncHours))
                {
                    _ = AutoSyncSubscriptionsAsync();
                }
                string hostId = Config.GetActiveHost()?.Id ?? "default";
                if (logs.Count > 0) RemoteHistoryStore.AppendUnique(hostId, logs);

                if ((Config.NotifyOnBlockedInbound || Config.NotifyOnBlockedOutbound) && !PromptOpen && !(Config.SuppressPopupsInFullscreen && Utils.IsUserInFullscreenOrBusy()))
                {
                    DateTime nowUtc = DateTime.UtcNow;
                    var cand = LinuxRuleDiagnostics.SelectAlertCandidate(logs, Config.NotifyOnBlockedInbound, Config.NotifyOnBlockedOutbound, LastLogWatermarkUtc, SeenLogIds, PromptCooldownUtc, nowUtc);
                    if (cand != null)
                    {
                        LinuxFwServerConfig? liveCfg = null;
                        try { liveCfg = (await Ssh.GetStatusAsync()).Config; } catch { }
                        cand = LinuxRuleDiagnostics.SelectAlertCandidate(logs, Config.NotifyOnBlockedInbound, Config.NotifyOnBlockedOutbound, LastLogWatermarkUtc, SeenLogIds, PromptCooldownUtc, nowUtc, liveCfg);
                    }
                    MarkLogsSeen(logs);
                    if (logs.Count > 0) { DateTime maxT = logs.Max(x => x.TimestampUtc); if (maxT > LastLogWatermarkUtc) LastLogWatermarkUtc = maxT; }
                    if (cand != null)
                    {
                        await PromptQuickRuleAsync(cand, null);
                        var post = await Ssh.GetBlockedLogsAsync(60); MarkLogsSeen(post);
                        if (post.Count > 0) { DateTime maxP = post.Max(x => x.TimestampUtc); if (maxP > LastLogWatermarkUtc) LastLogWatermarkUtc = maxP; }
                    }
                }
                else
                {
                    MarkLogsSeen(logs);
                    if (logs.Count > 0) { DateTime maxT = logs.Max(x => x.TimestampUtc); if (maxT > LastLogWatermarkUtc) LastLogWatermarkUtc = maxT; }
                }
            }
            catch { }
        }

        private async Task AutoSyncSubscriptionsAsync()
        {
            if (SubSyncInProgress || !Ssh.IsConnected) return;
            SubSyncInProgress = true;
            try
            {
                DateTime now = DateTime.UtcNow;
                string hostsText = System.IO.File.Exists(AppPaths.HostsBlocklistCachePath)
                    ? System.IO.File.ReadAllText(AppPaths.HostsBlocklistCachePath)
                    : string.Empty;
                var st = await Ssh.GetStatusAsync();
                bool changedHosts = false, changedIps = false;
                string ips = st.Config.Blocklists.CustomBlockedIps ?? string.Empty;

                foreach (var s in Config.Subscriptions)
                {
                    if (!s.Enabled || string.IsNullOrWhiteSpace(s.Url)) continue;
                    if ((now - s.LastUpdatedUtc).TotalHours < Config.BlocklistSyncHours) continue;
                    try
                    {
                        string dl = await BlocklistSyncHelper.DownloadTextAsync(s.Url);
                        s.LastUpdatedUtc = DateTime.UtcNow;
                        if (s.IsDomains)
                        {
                            hostsText = BlocklistSyncHelper.MergeDownloadedHostsText(hostsText, dl, s.Name, out int c);
                            s.LastEntryCount = c;
                            if (c > 0) changedHosts = true;
                        }
                        else
                        {
                            ips = BlocklistSyncHelper.MergeDownloadedIpsText(ips, dl, out int c);
                            s.LastEntryCount = c;
                            if (c > 0) changedIps = true;
                        }
                    }
                    catch { s.LastUpdatedUtc = DateTime.UtcNow; }
                }

                AppConfigStore.Save(Config);
                if (changedHosts)
                {
                    System.IO.File.WriteAllText(AppPaths.HostsBlocklistCachePath, hostsText);
                    if (st.Config.Blocklists.EnableBlocklists && st.Config.Blocklists.EnableHostsBlocklist && Ssh.IsConnected)
                    {
                        string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
                        await Ssh.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, hostsText, true));
                    }
                }
                if (changedIps && Ssh.IsConnected)
                {
                    st.Config.Blocklists.CustomBlockedIps = ips;
                    await Ssh.PushServerConfigAsync(st.Config, markMutation: false);
                }
            }
            catch { }
            finally { SubSyncInProgress = false; }
        }

        private void MarkLogsSeen(IEnumerable<BlockLogEntry> logs)
        {
            foreach (var l in logs)
                if (!string.IsNullOrEmpty(l.Id) && SeenLogIds.Add(l.Id))
                { SeenLogOrder.Enqueue(l.Id); while (SeenLogOrder.Count > 3000) SeenLogIds.Remove(SeenLogOrder.Dequeue()); }
        }

        internal async Task PromptQuickRuleAsync(BlockLogEntry entry, Form? owner)
        {
            if (PromptOpen || !EnsureUnlocked()) return;
            PromptOpen = true;
            try
            {
                using var dlg = new LinuxFwPromptForm(entry, Config, manualMode: owner != null);
                if (owner != null && !owner.IsDisposed && !owner.Disposing) dlg.ShowDialog(owner);
                else if (!IsDisposed && !Disposing) dlg.ShowDialog();
                else return;
                PromptCooldownUtc[LinuxRuleDiagnostics.GetDedupeKey(entry)] = DateTime.UtcNow.AddSeconds(60);
                if (dlg.Decision == PromptDecision.Dismiss || !Ssh.IsConnected) return;

                var st = await Ssh.GetStatusAsync();
                string target = string.IsNullOrEmpty(dlg.TargetSubjectValue) ? entry.ExePath : dlg.TargetSubjectValue;
                string kind = !string.IsNullOrEmpty(entry.ExePath) || target.StartsWith("/") ? "Executable" : "Service";
                string proto = string.IsNullOrWhiteSpace(entry.Protocol) ? "tcp" : entry.Protocol.ToLowerInvariant();

                if (dlg.Decision == PromptDecision.AllowAppAll && !string.IsNullOrEmpty(target))
                {
                    st.Config.AppExceptions.RemoveAll(x => string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase));
                    st.Config.AppExceptions.Add(new AppException { SubjectKind = kind, Target = target, PolicyKind = "UnrestrictedTcpUdp", Comment = "Quick Allow App" });
                }
                else if (dlg.Decision == PromptDecision.AllowApp5Mins && !string.IsNullOrEmpty(target))
                {
                    st.Config.AppExceptions.Add(new AppException { SubjectKind = kind, Target = target, PolicyKind = "UnrestrictedTcpUdp", ExpiresAtUtc = DateTime.UtcNow.AddMinutes(5), Comment = "Allow 5 mins" });
                }
                else if (dlg.Decision == PromptDecision.HardBlockApp && !string.IsNullOrEmpty(target))
                {
                    st.Config.AppExceptions.RemoveAll(x => string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase));
                    st.Config.AppExceptions.Add(new AppException { SubjectKind = kind, Target = target, PolicyKind = "HardBlock", Comment = "Quick Hard Block App" });
                }
                else if (dlg.Decision == PromptDecision.ApplyCustom)
                {
                    ApplyGranularToConfig(st.Config, entry, dlg, target, kind, proto);
                }
                await Ssh.PushServerConfigAsync(st.Config);
                await RefreshDashboardAsync();
            }
            catch (Exception ex) { if (!IsDisposed && !Disposing) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { PromptOpen = false; }
        }

        private static void ApplyGranularToConfig(LinuxFwServerConfig cfg, BlockLogEntry entry, LinuxFwPromptForm dlg, string target, string kind, string proto)
        {
            string act = dlg.CustomAction;
            string dir = dlg.SelectedDirection;
            if (dlg.SelectedScope == PromptScope.AppOnly && !string.IsNullOrEmpty(target))
            {
                cfg.AppExceptions.Add(new AppException { SubjectKind = kind, Target = target, PolicyKind = "RuleList", Rules = new List<GranularRule> { new() { Action = act, Direction = dir, Protocol = "any", Name = "App Rule" } }, Comment = $"Quick {act} App" });
            }
            else if (dlg.SelectedScope == PromptScope.IpOnly && !string.IsNullOrEmpty(entry.RemoteIP))
            {
                cfg.LanRules.Add(new LanIpRule { Address = entry.RemoteIP, Protocol = "any", InboundAction = (dir == "In" || dir == "InOut") ? act : "Default", OutboundAction = (dir == "Out" || dir == "InOut") ? act : "Default", Note = "Quick IP Rule" });
            }
            else if (dlg.SelectedScope == PromptScope.PortOnly && dlg.SelectedPort > 0)
            {
                cfg.AppExceptions.Add(new AppException { SubjectKind = "Global", Target = "*", PolicyKind = "RuleList", Rules = new List<GranularRule> { new() { Action = act, Direction = dir, Protocol = proto, LocalPorts = dir == "In" ? dlg.SelectedPort.ToString() : null, RemotePorts = dir != "In" ? dlg.SelectedPort.ToString() : null } }, Comment = $"Quick {act} Port :{dlg.SelectedPort}" });
            }
            else if (dlg.SelectedScope == PromptScope.IpAndPort && !string.IsNullOrEmpty(entry.RemoteIP) && dlg.SelectedPort > 0)
            {
                cfg.LanRules.Add(new LanIpRule { Address = entry.RemoteIP, Protocol = proto, InboundAction = (dir == "In" || dir == "InOut") ? act : "Default", InboundPorts = (dir == "In" || dir == "InOut") ? dlg.SelectedPort.ToString() : null, OutboundAction = (dir == "Out" || dir == "InOut") ? act : "Default", OutboundPorts = (dir == "Out" || dir == "InOut") ? dlg.SelectedPort.ToString() : null, Note = "Quick IP+Port" });
            }
            else if (!string.IsNullOrEmpty(target))
            {
                var ex = cfg.AppExceptions.FirstOrDefault(x => string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase) && x.PolicyKind == "RuleList");
                if (ex == null) { ex = new AppException { SubjectKind = kind, Target = target, PolicyKind = "RuleList", Rules = new List<GranularRule>(), Comment = "Granular App Rule" }; cfg.AppExceptions.Add(ex); }
                ex.Rules ??= new List<GranularRule>();
                bool needIp = dlg.SelectedScope == PromptScope.AppAndIp || dlg.SelectedScope == PromptScope.AppIpAndPort;
                bool needPort = (dlg.SelectedScope == PromptScope.AppAndPort || dlg.SelectedScope == PromptScope.AppIpAndPort) && dlg.SelectedPort > 0;
                if (dir == "InOut" && needPort)
                {
                    ex.Rules.Add(new GranularRule { Action = act, Direction = "In", Protocol = proto, RemoteAddresses = needIp ? entry.RemoteIP : null, LocalPorts = dlg.SelectedPort.ToString() });
                    ex.Rules.Add(new GranularRule { Action = act, Direction = "Out", Protocol = proto, RemoteAddresses = needIp ? entry.RemoteIP : null, RemotePorts = dlg.SelectedPort.ToString() });
                }
                else
                {
                    ex.Rules.Add(new GranularRule
                    {
                        Action = act, Direction = dir, Protocol = proto,
                        RemoteAddresses = needIp ? entry.RemoteIP : null,
                        LocalPorts = (dir == "In" && needPort) ? dlg.SelectedPort.ToString() : null,
                        RemotePorts = (dir == "Out" && needPort) ? dlg.SelectedPort.ToString() : null
                    });
                }
            }
        }

        internal void ShowConnections() { using var f = new RemoteConnectionsForm(this, Config, Ssh); f.ShowDialog(this); }
        internal void ShowRulesManager(int tab = 0, Form? owner = null) { using var f = new LinuxFwManagerForm(this, Config, Ssh, tab); f.ShowDialog(owner ?? this); if (Ssh.IsConnected) _ = RefreshDashboardAsync(); }
        internal void ShowUfwManager() { using var f = new UfwManagerForm(Config, Ssh, AgentInstalled); f.ShowDialog(this); if (Ssh.IsConnected) _ = RefreshDashboardAsync(); }
        internal void ShowFirewalldManager() { using var f = new FirewalldManagerForm(Config, Ssh, AgentInstalled); f.ShowDialog(this); if (Ssh.IsConnected) _ = RefreshDashboardAsync(); }
        internal void ShowHistory() { using var f = new RemoteHistoryForm(this, Config, Ssh); f.ShowDialog(this); }
        internal void ShowStatistics() { using var f = new RemoteStatisticsForm(Config, Ssh); f.ShowDialog(this); }
        internal void ShowSchedules() { using var f = new RemoteSchedulesForm(Config, Ssh); f.ShowDialog(this); }
        internal void ShowBlocklists() { using var f = new BlocklistEditorForm(Config, Ssh); f.ShowDialog(this); }
        internal void ShowFleet()
        {
            using var f = new MultiHostFleetForm(Config, Ssh, async hostId =>
            {
                if (Ssh.IsConnected) await DisconnectHostAsync();
                Config.ActiveHostId = hostId;
                AppConfigStore.Save(Config);
                ReloadHosts();
                await ConnectActiveHostAsync();
            });
            f.ShowDialog(this);
            if (Ssh.IsConnected) _ = RefreshDashboardAsync();
        }

        private void ShowSettings()
        {
            using var f = new SettingsForm(Config);
            if (f.ShowDialog(this) != DialogResult.OK) return;
            if (f.BackupRestored || f.AppearanceChanged)
            {
                if (MessageBox.Show(this, Utils.T("Restart LinuxFW Controller now to apply changes?", "Khởi động lại LinuxFW Controller ngay để áp dụng?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                { Program.RestartOnQuit = true; SuppressExit = true; Close(); }
            }
        }
    }
}
