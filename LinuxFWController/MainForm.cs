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
        private readonly Button btnConnToggle, btnDeployAgent, btnUninstallAgent, btnModeNormal, btnModeDisable, btnSnooze, btnSnoozeCancel, btnLearn;
        private readonly Button btnTileInbound, btnTileOutbound, btnTileLinuxFw, btnTileNativeFw, btnTileHistory, btnTileSchedules, btnTileConnections;
        private readonly CheckBox chkAlertIn, chkAlertOut;
        private readonly ComboBox cmbPolNetIn, cmbPolLanIn, cmbPolNetOut, cmbPolLanOut;
        private readonly ToolStripMenuItem trayModeNormal, trayModeLearning, trayModeDisable;
        private readonly ToolStripMenuItem[] trayNetInItems, trayLanInItems, trayNetOutItems, trayLanOutItems;
        private readonly ToolStripMenuItem trayRestoreInit, trayImportNative, trayUninstall, trayMgrInbound, trayMgrOutbound, trayMgrLinuxFw, trayMgrNativeFw, trayConnections, trayHistory, trayStatistics, traySchedules, trayBlocklists, trayFleet, traySettings, trayAlertIn, trayAlertOut;
        private readonly Label lblConnBadge, lblServerMeta, lblModeState, lblBandwidth, lblInboundSummary, lblOutboundSummary;
        private readonly ProgressBar pbBusy;
        private readonly ToolTip UiTips = new();
        private readonly System.Windows.Forms.Timer BgTimer;
        private Color DefaultModeBtnBackColor = SystemColors.Control;
        private bool SuppressNotifySync, SuppressNetBlockSync;

        private DateTime? SnoozeUntilUtc;
        private string SnoozeRestoreMode = "Normal";
        private DateTime LastLogWatermarkUtc = DateTime.MinValue;
        private readonly HashSet<string> SeenLogIds = new(StringComparer.Ordinal);
        private readonly Queue<string> SeenLogOrder = new();
        private readonly Dictionary<string, DateTime> PromptCooldownUtc = new(StringComparer.OrdinalIgnoreCase);
        private readonly Queue<BlockLogEntry> PendingAlertQueue = new();
        private DirectionalRulesForm? OpenInboundForm;
        private DirectionalRulesForm? OpenOutboundForm;
        private RemoteConnectionsForm? OpenConnForm;
        private RemoteHistoryForm? OpenHistForm;
        private RemoteStatisticsForm? OpenStatForm;
        private bool PromptOpen, SuppressExit, SubSyncInProgress, AgentInstalled, TickRunning;

        public MainForm(AppConfig cfg)
        {
            Config = cfg;
            this.Text = "LinuxFW Controller (Per-App Linux Firewall over SSH)";
            this.Icon = AppIcons.ShieldGrey;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.ClientSize = new Size(832, 616);
            this.MinimumSize = new Size(760, 588);

            var grpHost = new GroupBox { Text = Utils.T("Linux SSH Host (Ubuntu / Debian / Oracle Linux)", "Máy chủ Linux (Ubuntu / Debian / Oracle Linux)"), Location = new Point(12, 10), Size = new Size(808, 86), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            cmbHost = new ComboBox { Location = new Point(12, 24), Width = 358, DropDownStyle = ComboBoxStyle.DropDownList, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            btnConnToggle = new Button { Text = Utils.T("Connect SSH", "Kết nối SSH"), Location = new Point(376, 23), Size = new Size(106, 26), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnConnToggle.Click += async (_, _) => { if (Ssh.IsConnected) await DisconnectHostAsync(); else await ConnectActiveHostAsync(); };
            var btnAddHost = new Button { Text = Utils.T("Add...", "Thêm..."), Location = new Point(486, 23), Size = new Size(60, 26), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnAddHost.Click += (_, _) => AddHost();
            var btnEditHost = new Button { Text = Utils.T("Edit...", "Sửa..."), Location = new Point(550, 23), Size = new Size(56, 26), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnEditHost.Click += (_, _) => EditHost();
            btnDeployAgent = new Button { Text = Utils.T("Install / Update linuxfw", "Cài / Cập nhật linuxfw"), Location = new Point(612, 22), Size = new Size(184, 26), Enabled = false, Image = AppIcons.RefreshBitmap, TextImageRelation = TextImageRelation.ImageBeforeText, Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnDeployAgent.Click += async (_, _) => await DeployAgentAsync();
            btnUninstallAgent = new Button { Text = Utils.T("Uninstall linuxfw...", "Gỡ linuxfw..."), Location = new Point(612, 52), Size = new Size(184, 26), Enabled = false, Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText, Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnUninstallAgent.Click += async (_, _) => await UninstallAgentAsync();

            lblConnBadge = new Label { Text = Utils.T("Status: Disconnected", "Trạng thái: Chưa kết nối"), Location = new Point(12, 57), Width = 175, AutoEllipsis = true };
            lblServerMeta = new Label { Text = "", Location = new Point(192, 57), Width = 414, AutoEllipsis = true, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            grpHost.Controls.AddRange(new Control[] { cmbHost, btnConnToggle, btnAddHost, btnEditHost, btnDeployAgent, btnUninstallAgent, lblConnBadge, lblServerMeta });

            var grpMode = new GroupBox { Text = Utils.T("Firewall Mode && Inbound / Outbound Policy", "Chế độ Tường lửa && Chính sách Chiều Vào / Chiều Ra"), Location = new Point(12, 104), Size = new Size(808, 226), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            lblModeState = new Label { Text = Utils.T("LinuxFW: Disconnected", "LinuxFW: Chưa kết nối"), Font = new Font(this.Font, FontStyle.Bold), Location = new Point(14, 22), Size = new Size(496, 20), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };
            lblBandwidth = new Label { Text = "Up: - | Down: -", Location = new Point(516, 22), Size = new Size(276, 20), TextAlign = ContentAlignment.MiddleRight, Anchor = AnchorStyles.Top | AnchorStyles.Right };

            var tlpDirSummary = new TableLayoutPanel
            {
                Location = new Point(10, 44),
                Size = new Size(788, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                ColumnCount = 2,
                RowCount = 1,
                BackColor = Color.Transparent
            };
            tlpDirSummary.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
            tlpDirSummary.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
            tlpDirSummary.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            lblInboundSummary = new Label { Text = Utils.T("⬇ INBOUND: -", "⬇ CHIỀU VÀO: -"), Dock = DockStyle.Fill, Margin = new Padding(4, 1, 4, 0), AutoEllipsis = true };
            lblOutboundSummary = new Label { Text = Utils.T("⬆ OUTBOUND: -", "⬆ CHIỀU RA: -"), Dock = DockStyle.Fill, Margin = new Padding(4, 1, 4, 0), AutoEllipsis = true };
            tlpDirSummary.Controls.Add(lblInboundSummary, 0, 0);
            tlpDirSummary.Controls.Add(lblOutboundSummary, 1, 0);

            var tlpModeTop = new TableLayoutPanel { Location = new Point(10, 68), Size = new Size(788, 38), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, ColumnCount = 6, RowCount = 1, BackColor = Color.Transparent };
            tlpModeTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 22f));
            tlpModeTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 16f));
            tlpModeTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 22f));
            tlpModeTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 14f));
            tlpModeTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 13f));
            tlpModeTop.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 13f));
            tlpModeTop.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            btnModeNormal = new Button { Text = Utils.T("Normal (On)", "Bật (Normal)"), Dock = DockStyle.Fill, Margin = new Padding(3), AutoEllipsis = true, Image = AppIcons.ShieldGreenBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnModeNormal.Click += async (_, _) => await SwitchModeAsync("Normal");
            btnLearn = new Button { Text = Utils.T("Learning", "Học App"), Dock = DockStyle.Fill, Margin = new Padding(3), AutoEllipsis = true };
            btnLearn.Click += async (_, _) => await SwitchModeAsync("Learning");
            btnModeDisable = new Button { Text = Utils.T("Disable (UFW/FWD)", "Tắt (UFW/FWD)"), Dock = DockStyle.Fill, Margin = new Padding(3), AutoEllipsis = true };
            btnModeDisable.Click += async (_, _) => await SwitchModeAsync("Disabled");

            btnSnooze = new Button { Text = Utils.T("Snooze ▾", "Tạm tắt ▾"), Dock = DockStyle.Fill, Margin = new Padding(3), AutoEllipsis = true };
            var ctxSnooze = new ContextMenuStrip();
            ctxSnooze.Items.Add(Utils.T("Disable 5 mins (Auto-Restore)", "Tạm tắt 5 phút (Tự bật lại)"), null, async (_, _) => await StartSnoozeAsync(5));
            ctxSnooze.Items.Add(Utils.T("Disable 15 mins (Auto-Restore)", "Tạm tắt 15 phút (Tự bật lại)"), null, async (_, _) => await StartSnoozeAsync(15));
            ctxSnooze.Items.Add(Utils.T("Learning Mode 15 mins", "Chế độ Học (Learning) 15 phút"), null, async (_, _) => await StartSnoozeAsync(15, "Learning"));
            btnSnooze.Click += (_, _) => ctxSnooze.Show(btnSnooze, new Point(0, btnSnooze.Height));
            btnSnoozeCancel = new Button { Text = Utils.T("Cancel", "Hủy hẹn"), Dock = DockStyle.Fill, Margin = new Padding(3), AutoEllipsis = true, Enabled = false };
            btnSnoozeCancel.Click += async (_, _) => { SnoozeUntilUtc = null; UpdateSnoozeUi(); await SwitchModeAsync(SnoozeRestoreMode); };
            var btnRefresh = new Button { Text = Utils.T("Refresh", "Làm mới"), Dock = DockStyle.Fill, Margin = new Padding(3), AutoEllipsis = true };
            btnRefresh.Click += async (_, _) => await RefreshDashboardAsync();

            tlpModeTop.Controls.Add(btnModeNormal, 0, 0);
            tlpModeTop.Controls.Add(btnLearn, 1, 0);
            tlpModeTop.Controls.Add(btnModeDisable, 2, 0);
            tlpModeTop.Controls.Add(btnSnooze, 3, 0);
            tlpModeTop.Controls.Add(btnSnoozeCancel, 4, 0);
            tlpModeTop.Controls.Add(btnRefresh, 5, 0);

            var tlpQuickToggles = new TableLayoutPanel
            {
                Location = new Point(10, 112),
                Size = new Size(788, 104),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                ColumnCount = 4,
                RowCount = 3,
                BackColor = Color.Transparent
            };
            tlpQuickToggles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 17f));
            tlpQuickToggles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33f));
            tlpQuickToggles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 17f));
            tlpQuickToggles.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33f));
            tlpQuickToggles.RowStyles.Add(new RowStyle(SizeType.Absolute, 36f));
            tlpQuickToggles.RowStyles.Add(new RowStyle(SizeType.Absolute, 36f));
            tlpQuickToggles.RowStyles.Add(new RowStyle(SizeType.Absolute, 28f));

            ComboBox MakePolicyCombo(bool isIn, bool isLan)
            {
                var cmb = new ComboBox { Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList, Margin = new Padding(2, 4, 8, 2) };
                cmb.Items.AddRange(new object[]
                {
                    Utils.T("Block All + Exceptions (Rules)", "Chặn toàn bộ (Có ngoại lệ)"),
                    isIn ? Utils.T("Block ALL (No Ex, Keep SSH)", "Chặn toàn bộ (Không NL, giữ SSH)") : Utils.T("Block ALL (No Exceptions)", "Chặn toàn bộ (Không ngoại lệ)"),
                    isLan ? Utils.T("Allow All LAN (Except Block)", "Mở toàn bộ LAN (Trừ luật chặn)") : Utils.T("Allow (Except Block)", "Mở (Trừ luật chặn)")
                });
                cmb.SelectedIndex = 0;
                cmb.SelectedIndexChanged += async (_, _) => await ApplyDirectionalNetworkBlocksAsync();
                return cmb;
            }
            Label MakeZoneLbl(string text) => new Label { Text = text, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, Margin = new Padding(4, 2, 2, 2), AutoEllipsis = true };

            cmbPolNetIn = MakePolicyCombo(isIn: true, isLan: false);
            cmbPolLanIn = MakePolicyCombo(isIn: true, isLan: true);
            cmbPolNetOut = MakePolicyCombo(isIn: false, isLan: false);
            cmbPolLanOut = MakePolicyCombo(isIn: false, isLan: true);

            chkAlertIn = new CheckBox
            {
                Text = Utils.T("⬇ Inbound Alerts (IN)", "⬇ Thông báo chiều vào"),
                Dock = DockStyle.Fill,
                Margin = new Padding(4, 2, 4, 0),
                Checked = cfg.NotifyOnBlockedInbound
            };
            chkAlertIn.CheckedChanged += (_, _) =>
            {
                if (SuppressNotifySync) return;
                Config.NotifyOnBlockedInbound = chkAlertIn.Checked;
                AppConfigStore.Save(Config);
                SyncNotifyToggles();
            };

            chkAlertOut = new CheckBox
            {
                Text = Utils.T("⬆ Outbound Alerts (OUT)", "⬆ Thông báo chiều ra"),
                Dock = DockStyle.Fill,
                Margin = new Padding(4, 2, 4, 0),
                Checked = cfg.NotifyOnBlockedOutbound
            };
            chkAlertOut.CheckedChanged += (_, _) =>
            {
                if (SuppressNotifySync) return;
                Config.NotifyOnBlockedOutbound = chkAlertOut.Checked;
                AppConfigStore.Save(Config);
                SyncNotifyToggles();
            };

            tlpQuickToggles.Controls.Add(MakeZoneLbl(Utils.T("⬇ Net In:", "⬇ Internet Vào:")), 0, 0);
            tlpQuickToggles.Controls.Add(cmbPolNetIn, 1, 0);
            tlpQuickToggles.Controls.Add(MakeZoneLbl(Utils.T("⬆ Net Out:", "⬆ Internet Ra:")), 2, 0);
            tlpQuickToggles.Controls.Add(cmbPolNetOut, 3, 0);
            tlpQuickToggles.Controls.Add(MakeZoneLbl(Utils.T("⬇ LAN In:", "⬇ LAN Vào:")), 0, 1);
            tlpQuickToggles.Controls.Add(cmbPolLanIn, 1, 1);
            tlpQuickToggles.Controls.Add(MakeZoneLbl(Utils.T("⬆ LAN Out:", "⬆ LAN Ra:")), 2, 1);
            tlpQuickToggles.Controls.Add(cmbPolLanOut, 3, 1);
            tlpQuickToggles.Controls.Add(chkAlertIn, 0, 2);
            tlpQuickToggles.SetColumnSpan(chkAlertIn, 2);
            tlpQuickToggles.Controls.Add(chkAlertOut, 2, 2);
            tlpQuickToggles.SetColumnSpan(chkAlertOut, 2);

            grpMode.Controls.AddRange(new Control[] { lblModeState, lblBandwidth, tlpDirSummary, tlpModeTop, tlpQuickToggles });

            var grpActions = new GroupBox { Text = Utils.T("Management", "Quản lý"), Location = new Point(12, 338), Size = new Size(808, 224), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };

            Button MakeTile(string text, EventHandler act, bool hero = false)
            {
                var b = new Button { Text = text, Dock = DockStyle.Fill, Margin = new Padding(4), AutoEllipsis = true };
                if (hero) b.Font = new Font(this.Font, FontStyle.Bold);
                b.Click += act;
                return b;
            }

            var tlpHero = new TableLayoutPanel { Location = new Point(10, 22), Size = new Size(788, 52), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, ColumnCount = 3, RowCount = 1, BackColor = Color.Transparent };
            for (int c = 0; c < 3; c++) tlpHero.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.333f));
            tlpHero.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            btnTileInbound = MakeTile(Utils.T("⬇ Inbound Rules", "⬇ Inbound Rules"), (_, _) => ShowInboundRules(), hero: true);
            btnTileOutbound = MakeTile(Utils.T("⬆ Outbound Rules", "⬆ Outbound Rules"), (_, _) => ShowOutboundRules(), hero: true);
            btnTileConnections = MakeTile(Utils.T("Connections", "Xem kết nối"), (_, _) => ShowConnections(), hero: true);
            tlpHero.Controls.Add(btnTileInbound, 0, 0);
            tlpHero.Controls.Add(btnTileOutbound, 1, 0);
            tlpHero.Controls.Add(btnTileConnections, 2, 0);

            var tlpActions = new TableLayoutPanel { Location = new Point(10, 82), Size = new Size(788, 128), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, ColumnCount = 4, RowCount = 2, BackColor = Color.Transparent };
            for (int c = 0; c < 4; c++) tlpActions.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25f));
            for (int r = 0; r < 2; r++) tlpActions.RowStyles.Add(new RowStyle(SizeType.Percent, 50f));

            btnTileLinuxFw = MakeTile(Utils.T("Overview", "Tổng hợp"), (_, _) => ShowRulesManager(LinuxFwManagerForm.TabApps));
            btnTileNativeFw = MakeTile(Utils.T("UFW / FWD", "Tường lửa gốc (UFW / FWD)"), async (_, _) => await OpenSmartNativeManagerAsync());
            btnTileHistory = MakeTile(Utils.T("Blocked History", "Lịch sử chặn"), (_, _) => ShowHistory());
            var btnTileStats = MakeTile(Utils.T("Statistics", "Thống kê"), (_, _) => ShowStatistics());

            btnTileSchedules = MakeTile(Utils.T("Schedules", "Lên lịch"), (_, _) => ShowSchedules());
            var btnTileBlocklists = MakeTile(Utils.T("Blocklists && URL Feeds", "Blocklists && URL Feeds"), (_, _) => ShowBlocklists());
            var btnTileFleet = MakeTile(Utils.T("Multi-Host", "Quản lý đa máy chủ"), (_, _) => ShowFleet());
            var btnTileSettings = MakeTile(Utils.T("Settings", "Cài đặt"), (_, _) => ShowSettings());

            tlpActions.Controls.Add(btnTileLinuxFw, 0, 0);
            tlpActions.Controls.Add(btnTileNativeFw, 1, 0);
            tlpActions.Controls.Add(btnTileHistory, 2, 0);
            tlpActions.Controls.Add(btnTileStats, 3, 0);
            tlpActions.Controls.Add(btnTileSchedules, 0, 1);
            tlpActions.Controls.Add(btnTileBlocklists, 1, 1);
            tlpActions.Controls.Add(btnTileFleet, 2, 1);
            tlpActions.Controls.Add(btnTileSettings, 3, 1);
            grpActions.Controls.AddRange(new Control[] { tlpHero, tlpActions });

            var lblFoot = new LinkLabel { Text = Utils.T("Portable Data...", "Dữ liệu Portable..."), Location = new Point(12, 578), Size = new Size(160, 20), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, AutoEllipsis = true };
            lblFoot.LinkClicked += (_, _) =>
            {
                try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(AppPaths.DataPath) { UseShellExecute = true }); } catch { }
            };
            pbBusy = new ProgressBar { Location = new Point(656, 579), Size = new Size(164, 16), Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 28, Visible = false, Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            Controls.AddRange(new Control[] { grpHost, grpMode, grpActions, lblFoot, pbBusy });

            TrayMenu = new ContextMenuStrip();
            TrayMenu.Items.Add(Utils.T("Open Dashboard", "Mở Bảng điều khiển"), null, (_, _) => { Show(); WindowState = FormWindowState.Normal; Activate(); });
            TrayMenu.Items.Add(new ToolStripSeparator());
            trayModeNormal = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Mode: Normal", "Chế độ: Normal (Theo App)"), null, async (_, _) => await SwitchModeAsync("Normal"));
            trayModeLearning = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Mode: Learning", "Chế độ: Học App (Learning)"), null, async (_, _) => await SwitchModeAsync("Learning"));
            trayModeDisable = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Disable LinuxFW (Restore UFW/firewalld)", "Tắt LinuxFW (Khôi phục UFW/firewalld)"), null, async (_, _) => await SwitchModeAsync("Disabled"));
            trayRestoreInit = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Restore Initial Config (Pre-Session)", "Khôi phục cấu hình ban đầu"), null, async (_, _) => await RestoreInitialAsync());
            trayImportNative = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Import Rules from UFW / firewalld...", "Nhập quy tắc từ UFW / firewalld..."), null, async (_, _) => { if (Ssh.IsConnected) { var msg = await Ssh.ImportNativeRulesAsync(); await RefreshDashboardAsync(); MessageBox.Show(this, msg, "LinuxFW"); } });
            trayUninstall = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Uninstall linuxfw on Linux...", "Gỡ linuxfw khỏi Linux..."), null, async (_, _) => await UninstallAgentAsync());
            TrayMenu.Items.Add(new ToolStripSeparator());
            ToolStripMenuItem[] MakeZoneTray(string title, bool isIn, bool isLan, string zoneKey)
            {
                var root = new ToolStripMenuItem(title);
                var mEx = new ToolStripMenuItem(Utils.T("Block All + Exceptions (Rules)", "Chặn toàn bộ (Có ngoại lệ)")) { Tag = ZonePolicyHelper.BlockWithExceptions };
                var mAll = new ToolStripMenuItem(isIn ? Utils.T("Block ALL (No Ex, Keep SSH)", "Chặn toàn bộ (Không NL, giữ SSH)") : Utils.T("Block ALL (No Exceptions)", "Chặn toàn bộ (Không ngoại lệ)")) { Tag = ZonePolicyHelper.BlockAll };
                var mOp = new ToolStripMenuItem(isLan ? Utils.T("Allow All LAN (Except Block)", "Mở toàn bộ LAN (Trừ luật chặn)") : Utils.T("Allow (Except Block)", "Mở (Trừ luật chặn)")) { Tag = ZonePolicyHelper.AllowAll };
                foreach (var it in new[] { mEx, mAll, mOp })
                {
                    it.Click += async (s, _) => { if (s is ToolStripMenuItem m && m.Tag is string pol) await SetZonePolicyFromTrayAsync(zoneKey, pol); };
                    root.DropDownItems.Add(it);
                }
                TrayMenu.Items.Add(root);
                return new[] { mEx, mAll, mOp };
            }
            trayNetInItems = MakeZoneTray(Utils.T("⬇ Internet Inbound Policy", "⬇ Internet chiều vào"), true, false, "NetIn");
            trayNetOutItems = MakeZoneTray(Utils.T("⬆ Internet Outbound Policy", "⬆ Internet chiều ra"), false, false, "NetOut");
            trayLanInItems = MakeZoneTray(Utils.T("⬇ LAN Inbound Policy", "⬇ LAN chiều vào"), true, true, "LanIn");
            trayLanOutItems = MakeZoneTray(Utils.T("⬆ LAN Outbound Policy", "⬆ LAN chiều ra"), false, true, "LanOut");
            trayAlertIn = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("⬇ Inbound Alerts (IN)", "⬇ Thông báo chiều vào"), null, (_, _) => { Config.NotifyOnBlockedInbound = !Config.NotifyOnBlockedInbound; AppConfigStore.Save(Config); SyncNotifyToggles(); });
            trayAlertOut = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("⬆ Outbound Alerts (OUT)", "⬆ Thông báo chiều ra"), null, (_, _) => { Config.NotifyOnBlockedOutbound = !Config.NotifyOnBlockedOutbound; AppConfigStore.Save(Config); SyncNotifyToggles(); });
            TrayMenu.Items.Add(new ToolStripSeparator());
            trayMgrInbound = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("⬇ Inbound Rules...", "⬇ Inbound Rules..."), null, (_, _) => ShowInboundRules());
            trayMgrOutbound = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("⬆ Outbound Rules...", "⬆ Outbound Rules..."), null, (_, _) => ShowOutboundRules());
            trayConnections = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Show Connections...", "Xem kết nối..."), null, (_, _) => ShowConnections());
            trayMgrLinuxFw = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Overview...", "Tổng hợp..."), null, (_, _) => ShowRulesManager(LinuxFwManagerForm.TabApps));
            trayMgrNativeFw = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Native Firewall (UFW / FWD)...", "Tường lửa gốc (UFW / FWD)..."), null, async (_, _) => await OpenSmartNativeManagerAsync());
            TrayMenu.Items.Add(new ToolStripSeparator());
            trayHistory = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Blocked History...", "Lịch sử chặn..."), null, (_, _) => ShowHistory());
            trayStatistics = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Statistics...", "Thống kê..."), null, (_, _) => ShowStatistics());
            traySchedules = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Schedules...", "Lên lịch..."), null, (_, _) => ShowSchedules());
            trayBlocklists = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Blocklists & URL Feeds...", "Soạn Blocklists & URL Feeds..."), null, (_, _) => ShowBlocklists());
            trayFleet = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Multi-Host Manager...", "Quản lý đa máy chủ..."), null, (_, _) => ShowFleet());
            traySettings = (ToolStripMenuItem)TrayMenu.Items.Add(Utils.T("Settings...", "Cài đặt..."), null, (_, _) => ShowSettings());
            TrayMenu.Items.Add(Utils.T("Startup Ports Wizard...", "Wizard mở cổng mặc định..."), null, async (_, _) => { if (Ssh.IsConnected && Ssh.IsAgentInstalled) { await RunStartupWizardAsync(this); await RefreshDashboardAsync(); } else MessageBox.Show(this, Utils.T("Connect via SSH to a host with linuxfw installed first.", "Hãy kết nối SSH tới máy chủ đã cài linuxfw trước."), "LinuxFW Controller"); });
            TrayMenu.Items.Add(Utils.T("Default Ports Note...", "Ghi chú cổng mặc định..."), null, (_, _) => LinuxFwManagerForm.ShowDefaultPortsGuide(this, Config, Config.GetActiveHost()?.ProtectedSshPort ?? 22));
            TrayMenu.Items.Add(new ToolStripSeparator());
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
            UiTips.SetToolTip(btnModeNormal, Utils.T(
                "Strict Default-Deny: Blocks unmatched Inbound, Outbound, AND LAN traffic by default.\nProtected SSH Port always stays open; choose optional ports/services in Startup Ports Wizard.",
                "Chặn mặc định (Strict): Chặn cả Chiều Vào, Chiều Ra và mạng LAN khi chưa có rule.\nLuôn giữ mở cổng SSH bảo vệ; các cổng/dịch vụ khác bật qua Wizard mở cổng mặc định."));
            UiTips.SetToolTip(btnLearn, Utils.T("Temporarily allow & auto-create rules for observed Apps/Ports.", "Tự động học và ghi nhận quy tắc cho App/Cổng phát sinh."));
            UiTips.SetToolTip(btnModeDisable, Utils.T("Stop linuxfw filtering and hand control back to UFW / firewalld.", "Tắt lọc linuxfw và khôi phục quyền cho UFW / firewalld."));
            UiTips.SetToolTip(cmbPolNetIn, Utils.T("Control Internet Inbound: Block + configured Allow Rules (recommended), Block ALL (keep SSH), or Allow (except Block rules).", "Chính sách Internet chiều vào: Chặn có ngoại lệ (cho các rule đã cấu hình), Chặn toàn bộ (giữ SSH), hoặc Mở (trừ luật chặn)."));
            UiTips.SetToolTip(cmbPolNetOut, Utils.T("Control Internet Outbound: Block + configured Allow Rules (e.g. apt 80/443, DNS 53), Block ALL (no exceptions), or Allow (except Block rules).", "Chính sách Internet chiều ra: Chặn có ngoại lệ (cho các rule đang mở như 80/443, DNS 53), Chặn toàn bộ (không ngoại lệ), hoặc Mở (trừ luật chặn)."));
            UiTips.SetToolTip(cmbPolLanIn, Utils.T("Control LAN Inbound: Block + configured LAN/App rules, Block ALL LAN (keep SSH), or Open LAN.", "Chính sách LAN chiều vào: Chặn có ngoại lệ (theo rule), Chặn toàn bộ LAN (giữ SSH), hoặc Mở toàn bộ LAN."));
            UiTips.SetToolTip(cmbPolLanOut, Utils.T("Control LAN Outbound: Block + configured LAN/App rules, Block ALL LAN, or Open LAN.", "Chính sách LAN chiều ra: Chặn có ngoại lệ (theo rule), Chặn toàn bộ LAN, hoặc Mở toàn bộ LAN."));
            UiTips.SetToolTip(chkAlertIn, Utils.T("Show popup alert when an external Inbound connection is blocked.", "Hiện popup khi có kết nối từ ngoài VÀO máy chủ bị chặn."));
            UiTips.SetToolTip(chkAlertOut, Utils.T("Show popup alert when a Linux app Outbound connection is blocked.", "Hiện popup khi có App trên máy chủ gọi RA ngoài bị chặn."));
            UiTips.SetToolTip(btnTileInbound, Utils.T("Manage Incoming rules (Apps, IPs, Ports, Docker) like Windows Firewall.", "Quản lý toàn bộ quy tắc Chiều Vào (App, IP, Cổng, Docker)."));
            UiTips.SetToolTip(btnTileOutbound, Utils.T("Manage Outgoing rules (Apps, IPs, Ports, Docker) like Windows Firewall.", "Quản lý toàn bộ quy tắc Chiều Ra (App, IP, Cổng, Docker)."));
            UiTips.SetToolTip(btnTileConnections, Utils.T("Live connections per App/PID with Local IP, rDNS, SHA-256 signature, CPU/RAM.", "Xem kết nối trực tiếp theo App/PID kèm IP nguồn, rDNS, chữ ký số, CPU/RAM."));
            UiTips.SetToolTip(btnTileLinuxFw, Utils.T("All tabs: Apps & Services, Ports, IP Internet, LAN Network, Domains, Docker & Container, Interfaces, Kernel Policy.", "Quản lý chi tiết theo từng phân hệ: App & Dịch vụ, Cổng, IP Internet, Mạng LAN, Tên miền, Docker & Container, Card mạng, Chính sách & Kernel."));
            SyncNotifyToggles();
            UpdateModeControlsState(null);
            this.Shown += async (_, _) =>
            {
                if (Config.AutoConnectLastHostOnStartup && Config.GetActiveHost() != null && !Ssh.IsConnected)
                    await ConnectActiveHostAsync();
            };
        }

        private void SyncNotifyToggles()
        {
            SuppressNotifySync = true;
            chkAlertIn.Checked = Config.NotifyOnBlockedInbound;
            chkAlertOut.Checked = Config.NotifyOnBlockedOutbound;
            trayAlertIn.Checked = Config.NotifyOnBlockedInbound;
            trayAlertOut.Checked = Config.NotifyOnBlockedOutbound;
            SuppressNotifySync = false;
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

        private void UpdateSnoozeUi()
        {
            if (IsDisposed || Disposing) return;
            if (!SnoozeUntilUtc.HasValue)
            {
                btnSnoozeCancel.Enabled = false;
                btnSnoozeCancel.Text = Utils.T("Cancel Snooze", "Hủy hẹn giờ");
                return;
            }
            TimeSpan rem = SnoozeUntilUtc.Value - DateTime.UtcNow;
            if (rem < TimeSpan.Zero) rem = TimeSpan.Zero;
            btnSnoozeCancel.Enabled = true;
            btnSnoozeCancel.Text = Utils.T($"Cancel ({(int)rem.TotalMinutes}:{rem.Seconds:00})", $"Hủy ({(int)rem.TotalMinutes}:{rem.Seconds:00})");
        }

        internal void BringToFrontFromExternalSignal()
        {
            if (IsDisposed || Disposing || !IsHandleCreated) return;
            try
            {
                BeginInvoke((MethodInvoker)(() =>
                {
                    if (IsDisposed || Disposing) return;
                    Show();
                    if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
                    Activate();
                }));
            }
            catch { }
        }

        private void UpdateModeControlsState(HostStatusSnapshot? st)
        {
            bool connected = Ssh.IsConnected && st != null;
            bool hasAgent = connected && Ssh.IsAgentInstalled;

            btnModeNormal.Enabled = connected;
            btnModeDisable.Enabled = connected;
            btnLearn.Enabled = hasAgent;
            btnSnooze.Enabled = hasAgent;
            btnTileInbound.Enabled = connected;
            btnTileOutbound.Enabled = connected;
            btnTileLinuxFw.Enabled = connected;
            btnTileNativeFw.Enabled = connected;
            btnTileConnections.Enabled = connected;
            btnTileHistory.Enabled = !connected || hasAgent;
            btnTileSchedules.Enabled = hasAgent;

            SuppressNetBlockSync = true;
            try
            {
                var zp = hasAgent ? ZonePolicyHelper.Resolve(st!.Config) : new EffectiveZonePolicies();
                int PolToIdx(string p) => p == ZonePolicyHelper.BlockAll ? 1 : (p == ZonePolicyHelper.AllowAll ? 2 : 0);
                void SyncZoneUi(ComboBox cmb, ToolStripMenuItem[] items, string pol)
                {
                    cmb.Enabled = hasAgent;
                    cmb.SelectedIndex = hasAgent ? PolToIdx(pol) : 0;
                    foreach (var it in items)
                    {
                        it.Enabled = hasAgent;
                        it.Checked = hasAgent && string.Equals(it.Tag?.ToString(), pol, StringComparison.Ordinal);
                    }
                }
                SyncZoneUi(cmbPolNetIn, trayNetInItems, zp.InboundInternet);
                SyncZoneUi(cmbPolLanIn, trayLanInItems, zp.InboundLan);
                SyncZoneUi(cmbPolNetOut, trayNetOutItems, zp.OutboundInternet);
                SyncZoneUi(cmbPolLanOut, trayLanOutItems, zp.OutboundLan);
            }
            finally { SuppressNetBlockSync = false; }

            if (!connected)
            {
                btnConnToggle.Text = Utils.T("Connect SSH", "Kết nối SSH");
                btnTileNativeFw.Text = Utils.T("Native Firewall (UFW / FWD)", "Tường lửa gốc (UFW / FWD)");
            }
            else
            {
                btnConnToggle.Text = Utils.T("Disconnect SSH", "Ngắt SSH");
                if (st!.UfwInstalled && st.FirewalldInstalled)
                    btnTileNativeFw.Text = Utils.T("UFW / firewalld Manager...", "Quản lý UFW / firewalld...");
                else if (st.UfwInstalled)
                    btnTileNativeFw.Text = Utils.T("UFW Firewall Manager", "Quản lý UFW");
                else if (st.FirewalldInstalled)
                    btnTileNativeFw.Text = Utils.T("firewalld Manager", "Quản lý firewalld");
                else
                    btnTileNativeFw.Text = Utils.T("Install UFW / firewalld...", "Cài UFW / firewalld...");
            }

            trayModeNormal.Enabled = connected;
            trayModeDisable.Enabled = connected;
            trayModeLearning.Enabled = hasAgent;
            trayRestoreInit.Enabled = hasAgent;
            trayImportNative.Enabled = hasAgent;
            trayUninstall.Enabled = hasAgent;
            trayMgrInbound.Enabled = connected;
            trayMgrOutbound.Enabled = connected;
            trayMgrLinuxFw.Enabled = connected;
            trayMgrNativeFw.Enabled = connected;
            trayConnections.Enabled = connected;
            trayHistory.Enabled = !connected || hasAgent;
            trayStatistics.Enabled = !connected || hasAgent;
            traySchedules.Enabled = hasAgent;
            trayBlocklists.Enabled = connected;
            trayFleet.Enabled = true;
            traySettings.Enabled = true;
            trayModeNormal.Text = connected && !hasAgent ? btnModeNormal.Text : Utils.T("Mode: Normal", "Chế độ: Normal (Theo App)");
            trayModeDisable.Text = connected && !hasAgent ? btnModeDisable.Text : Utils.T("Disable LinuxFW (Restore UFW/firewalld)", "Tắt LinuxFW (Khôi phục UFW/firewalld)");

            string activeMode = connected ? (st!.Mode ?? string.Empty) : string.Empty;
            if (!connected)
            {
                lblInboundSummary.Text = Utils.T("⬇ INBOUND (IN): Disconnected", "⬇ CHIỀU VÀO (IN): Chưa kết nối");
                lblOutboundSummary.Text = Utils.T("⬆ OUTBOUND (OUT): Disconnected", "⬆ CHIỀU RA (OUT): Chưa kết nối");
            }
            else if (!hasAgent)
            {
                bool active = string.Equals(activeMode, "Normal", StringComparison.OrdinalIgnoreCase);
                lblInboundSummary.Text = active
                    ? Utils.T("⬇ INBOUND (IN): Filtered by UFW / firewalld", "⬇ CHIỀU VÀO (IN): Đang lọc qua UFW / firewalld")
                    : Utils.T("⬇ INBOUND (IN): Native firewall OFF (Allow all)", "⬇ CHIỀU VÀO (IN): Tường lửa gốc TẮT");
                lblOutboundSummary.Text = Utils.T("⬆ OUTBOUND (OUT): Native default (mostly Allow)", "⬆ CHIỀU RA (OUT): Theo mặc định UFW/FWD");
            }
            else
            {
                var zp = ZonePolicyHelper.Resolve(st!.Config);
                string netInTxt = ZonePolicyHelper.FormatShortVi(zp.InboundInternet, true);
                string lanInTxt = ZonePolicyHelper.FormatShortVi(zp.InboundLan, true);
                string netOutTxt = ZonePolicyHelper.FormatShortVi(zp.OutboundInternet, false);
                string lanOutTxt = ZonePolicyHelper.FormatShortVi(zp.OutboundLan, false);
                (lblInboundSummary.Text, lblOutboundSummary.Text) = activeMode switch
                {
                    "LanOnly" => (
                        Utils.T("⬇ IN: LAN Only (Internet blocked)", "⬇ VÀO: Chỉ mạng LAN (Chặn Internet)"),
                        Utils.T("⬆ OUT: LAN Only (Internet blocked)", "⬆ RA: Chỉ mạng LAN (Chặn Internet)")),
                    "BlockAll" => (
                        Utils.T("⬇ IN: BLOCK ALL (Keep SSH)", "⬇ VÀO: CHẶN TẤT CẢ (Giữ SSH)"),
                        Utils.T("⬆ OUT: BLOCK ALL", "⬆ RA: CHẶN TẤT CẢ")),
                    "Learning" => (
                        Utils.T($"⬇ IN: Auto-Learn | Net: {netInTxt} | LAN: {lanInTxt}", $"⬇ VÀO: Tự học | Net: {netInTxt} | LAN: {lanInTxt}"),
                        Utils.T($"⬆ OUT: Auto-Learn | Net: {netOutTxt} | LAN: {lanOutTxt}", $"⬆ RA: Tự học | Net: {netOutTxt} | LAN: {lanOutTxt}")),
                    "Disabled" => (
                        Utils.T("⬇ IN: LinuxFW Disabled (Native/Open)", "⬇ VÀO: Đã tắt lọc LinuxFW"),
                        Utils.T("⬆ OUT: LinuxFW Disabled (Allow All)", "⬆ RA: Đã tắt lọc LinuxFW")),
                    _ => (
                        Utils.T($"⬇ IN: Net [{netInTxt}] | LAN [{lanInTxt}]", $"⬇ VÀO: Net [{netInTxt}] | LAN [{lanInTxt}]"),
                        Utils.T($"⬆ OUT: Net [{netOutTxt}] | LAN [{lanOutTxt}]", $"⬆ RA: Net [{netOutTxt}] | LAN [{lanOutTxt}]"))
                };
            }
            trayModeNormal.Checked = connected && string.Equals(activeMode, "Normal", StringComparison.OrdinalIgnoreCase);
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
            Color grayAct = dark ? Color.FromArgb(66, 66, 66) : Color.FromArgb(228, 228, 228);

            StyleModeBtn(btnModeNormal, connected && string.Equals(activeMode, "Normal", StringComparison.OrdinalIgnoreCase), hasAgent ? greenAct : blueAct);
            StyleModeBtn(btnLearn, hasAgent && string.Equals(activeMode, "Learning", StringComparison.OrdinalIgnoreCase), blueAct);
            StyleModeBtn(btnModeDisable, connected && string.Equals(activeMode, "Disabled", StringComparison.OrdinalIgnoreCase), grayAct);
            UiTips.SetToolTip(lblConnBadge, lblConnBadge.Text);
            UiTips.SetToolTip(lblInboundSummary, lblInboundSummary.Text);
            UiTips.SetToolTip(lblOutboundSummary, lblOutboundSummary.Text);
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

            btnConnToggle.Enabled = false;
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
                btnConnToggle.Text = Utils.T("Disconnect SSH", "Ngắt SSH"); btnDeployAgent.Enabled = true;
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
            finally { SetBusy(false); if (!IsDisposed) { btnConnToggle.Enabled = true; btnConnToggle.Text = Ssh.IsConnected ? Utils.T("Disconnect SSH", "Ngắt SSH") : Utils.T("Connect SSH", "Kết nối SSH"); } }
        }

        private async Task DeployAgentAsync()
        {
            if (!Ssh.IsConnected) return;
            btnDeployAgent.Enabled = false;
            SetBusy(true);
            lblModeState.Text = Utils.T("Installing linuxfw on Linux...", "Đang cài đặt linuxfw lên Linux...");
            try
            {
                bool wasInstalledBefore = AgentInstalled || Ssh.IsAgentInstalled;
                await Ssh.DeployOrUpdateAgentAsync();
                AgentInstalled = true;
                btnUninstallAgent.Enabled = true;
                var st = await Ssh.GetStatusAsync();
                var host = Config.GetActiveHost();
                if (host != null && host.ProtectedSshPort != 22)
                {
                    st.Config.ProtectedSshPort = host.ProtectedSshPort;
                    await Ssh.PushServerConfigAsync(st.Config, markMutation: false);
                }
                if (!wasInstalledBefore || (host != null && !Config.CompletedWizardHostIds.Contains(host.Id)))
                    await RunStartupWizardAsync(this, st, markMutation: false);
                string defaultHosts = BlocklistSyncHelper.EnsureDefaultHostsCache();
                if (!string.IsNullOrWhiteSpace(defaultHosts) && st.Config.Blocklists.EnableBlocklists && st.Config.Blocklists.EnableHostsBlocklist)
                {
                    string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
                    if (string.IsNullOrWhiteSpace(BlocklistSyncHelper.ExtractCustomBlockSection(remoteEtc)))
                        await Ssh.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, defaultHosts, true));
                }
                await InitializeLogWatermarkAsync();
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
                    int nativeSshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
                    lblServerMeta.Text = $"{st.OSPrettyName} | Native: {nativeText} | {Utils.T($"SSH Protected: TCP {nativeSshPort}", $"SSH Bảo vệ: TCP {nativeSshPort}")}";
                    UiTips.SetToolTip(lblServerMeta, lblServerMeta.Text);
                    if (!st.UfwInstalled && !st.FirewalldInstalled)
                    {
                        btnModeNormal.Text = Utils.T("Install UFW / FWD...", "Cài UFW / FWD...");
                        btnModeDisable.Text = Utils.T("Disable UFW / FWD", "Tắt UFW / FWD");
                        lblModeState.Text = Utils.T("linuxfw / UFW / firewalld not installed", "Chưa cài linuxfw (cũng chưa có UFW / firewalld)");
                        this.Text = "LinuxFW Controller (Per-App Linux Firewall over SSH)";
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
                    string hostTag = Ssh.CurrentProfile?.Host ?? "SSH";
                    this.Text = $"LinuxFW Controller — {hostTag} [{nativeText}: {(st.Mode == "Normal" ? "ON" : "OFF")}]";
                    SetTrayTextSafe($"LinuxFW: {hostTag} ({nativeText}: {(st.Mode == "Normal" ? "ON" : "OFF")})");
                    UpdateModeControlsState(st);
                    return;
                }
                btnModeNormal.Text = Utils.T("Normal (On)", "Bật (Normal)");
                btnModeDisable.Text = Utils.T("Disable (UFW/FWD)", "Tắt (UFW/FWD)");
                trayModeNormal.Text = Utils.T("Mode: Normal", "Chế độ: Normal (Theo App)");
                trayModeDisable.Text = Utils.T("Disable LinuxFW (Restore UFW/firewalld)", "Tắt LinuxFW (Khôi phục UFW/firewalld)");
                string nativeDesc = string.IsNullOrEmpty(st.NativeFirewall) ? "" : $" | {(st.NativeTakenOver ? "Replaced" : "Native")}: {st.NativeFirewall}";
                int protSsh = st.Config.ProtectedSshPort > 0 ? st.Config.ProtectedSshPort : (Config.GetActiveHost()?.ProtectedSshPort ?? 22);
                lblServerMeta.Text = $"{st.OSPrettyName} ({st.SELinuxMode}) | linuxfw {st.DaemonVersion}{nativeDesc} | {Utils.T($"SSH Protected: TCP {protSsh}", $"SSH Bảo vệ: TCP {protSsh}")}";
                UiTips.SetToolTip(lblServerMeta, lblServerMeta.Text);
                lblModeState.Text = Utils.T($"LinuxFW: {st.Mode} | NFQ: {(st.NfQueueActive ? "ON" : "OFF")} | {st.AppExceptionsCount} App Rules",
                                            $"LinuxFW: {st.Mode} | NFQUEUE: {(st.NfQueueActive ? "BẬT" : "TẮT")} | {st.AppExceptionsCount} quy tắc App");
                lblBandwidth.Text = $"Up: {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} | Down: {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}";
                Icon ic = st.Mode switch { "Normal" => AppIcons.ShieldGreen, "BlockAll" => AppIcons.ShieldRed, "LanOnly" => AppIcons.ShieldYellow, "Learning" => AppIcons.ShieldBlue, _ => AppIcons.ShieldGrey };
                this.Icon = ic; Tray.Icon = ic;
                string activeHostTag = Ssh.CurrentProfile?.Host ?? "SSH";
                this.Text = $"LinuxFW Controller — {activeHostTag} [{st.Mode}]";
                SetTrayTextSafe($"LinuxFW: {activeHostTag} ({st.Mode})");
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

        internal async Task<bool> RunStartupWizardAsync(Form owner, HostStatusSnapshot? stOpt = null, bool markMutation = true)
        {
            if (!Ssh.IsConnected || !Ssh.IsAgentInstalled) return false;
            var st = stOpt ?? await Ssh.GetStatusAsync();
            var host = Config.GetActiveHost();
            string? sshIp = null;
            try
            {
                string rawIp = (await Ssh.RunCommandAsync("ip=$(printf '%s' \"${SSH_CLIENT%% *}\"); if [ -z \"$ip\" ]; then ip=$(who am i 2>/dev/null | sed -n 's/.*(\\(.*\\)).*/\\1/p' | head -n1); fi; printf '%s' \"$ip\"", asRoot: false)).StdOut.Trim();
                if (System.Net.IPAddress.TryParse(rawIp, out _)) sshIp = rawIp;
            }
            catch { }

            using var wiz = new InitialSetupWizardForm(st.Config, Config, sshIp, host?.ProtectedSshPort ?? st.Config.ProtectedSshPort);
            var res = wiz.ShowDialog(owner);
            if (host != null && !Config.CompletedWizardHostIds.Contains(host.Id))
            {
                Config.CompletedWizardHostIds.Add(host.Id);
                AppConfigStore.Save(Config);
            }
            if (res == DialogResult.OK)
            {
                InitialSetupHelper.ApplySelections(st.Config, wiz.ResultOptions, sshIp);
                await Ssh.PushServerConfigAsync(st.Config, markMutation);
                return true;
            }
            return false;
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
                if (Ssh.IsAgentInstalled && string.Equals(mode, "Normal", StringComparison.OrdinalIgnoreCase))
                {
                    var host = Config.GetActiveHost();
                    if (host != null && !Config.CompletedWizardHostIds.Contains(host.Id))
                        await RunStartupWizardAsync(this, null, markMutation: true);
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
            UpdateSnoozeUi();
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
            SnoozeUntilUtc = null;
            LastLogWatermarkUtc = DateTime.MinValue;
            PendingAlertQueue.Clear();
            UpdateSnoozeUi();
            Ssh.Disconnect(); SeenLogIds.Clear(); SeenLogOrder.Clear(); PromptCooldownUtc.Clear();
            btnConnToggle.Enabled = true; btnConnToggle.Text = Utils.T("Connect SSH", "Kết nối SSH"); btnDeployAgent.Enabled = false; btnUninstallAgent.Enabled = false;
            lblConnBadge.Text = Utils.T("Status: Disconnected", "Trạng thái: Chưa kết nối");
            lblServerMeta.Text = string.Empty;
            lblModeState.Text = Utils.T("LinuxFW: Disconnected", "LinuxFW: Chưa kết nối");
            lblBandwidth.Text = "Up: - | Down: -";
            btnModeNormal.Text = Utils.T("Normal (On)", "Bật (Normal)");
            btnModeDisable.Text = Utils.T("Disable (UFW/FWD)", "Tắt (UFW/FWD)");
            this.Text = "LinuxFW Controller (Per-App Linux Firewall over SSH)";
            this.Icon = AppIcons.ShieldGrey; Tray.Icon = AppIcons.ShieldGrey;
            SetTrayTextSafe("LinuxFW Controller (Disconnected)");
            UpdateModeControlsState(null);
        }

        private async Task BackgroundTickAsync()
        {
            if (TickRunning || !Ssh.IsConnected || IsDisposed || Disposing) return;
            TickRunning = true;
            try
            {
                await Ssh.SampleBandwidthOnlyAsync();
                if (!Ssh.IsConnected || IsDisposed || Disposing) return;
                lblBandwidth.Text = $"Up: {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} | Down: {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}";
                if (!AgentInstalled) return;
                if (SnoozeUntilUtc.HasValue)
                {
                    if (DateTime.UtcNow >= SnoozeUntilUtc.Value)
                    {
                        SnoozeUntilUtc = null;
                        UpdateSnoozeUi();
                        await Ssh.SetModeAsync(SnoozeRestoreMode);
                        await RefreshDashboardAsync();
                    }
                    else
                    {
                        UpdateSnoozeUi();
                    }
                }

                var logs = await Ssh.GetBlockedLogsAsync(100);
                if (!SubSyncInProgress && Config.BlocklistSyncHours > 0 && Config.Subscriptions.Any(s => s.Enabled && (DateTime.UtcNow - s.LastUpdatedUtc).TotalHours >= Config.BlocklistSyncHours))
                {
                    _ = AutoSyncSubscriptionsAsync();
                }
                string hostId = Config.GetActiveHost()?.Id ?? "default";
                if (logs.Count > 0) RemoteHistoryStore.AppendUnique(hostId, logs);

                bool suppressedByFullscreen = Config.SuppressPopupsInFullscreen && Utils.IsUserInFullscreenOrBusy();
                if ((Config.NotifyOnBlockedInbound || Config.NotifyOnBlockedOutbound) && !PromptOpen && !suppressedByFullscreen)
                {
                    DateTime nowUtc = DateTime.UtcNow;
                    var prelimBatch = LinuxRuleDiagnostics.SelectAlertBatch(
                        logs, Config.NotifyOnBlockedInbound, Config.NotifyOnBlockedOutbound,
                        LastLogWatermarkUtc, SeenLogIds, PromptCooldownUtc, nowUtc, liveConfig: null, maxCount: 8);

                    if (prelimBatch.Count > 0)
                    {
                        LinuxFwServerConfig? liveCfg = null;
                        try { liveCfg = (await Ssh.GetStatusAsync()).Config; } catch { }
                        var verified = LinuxRuleDiagnostics.SelectAlertBatch(
                            prelimBatch, Config.NotifyOnBlockedInbound, Config.NotifyOnBlockedOutbound,
                            LastLogWatermarkUtc, SeenLogIds, PromptCooldownUtc, nowUtc, liveConfig: liveCfg, maxCount: 8);
                        foreach (var cand in verified) PendingAlertQueue.Enqueue(cand);
                    }
                    MarkLogsSeen(logs);
                    if (logs.Count > 0) { DateTime maxT = logs.Max(x => x.TimestampUtc); if (maxT > LastLogWatermarkUtc) LastLogWatermarkUtc = maxT; }

                    while (PendingAlertQueue.Count > 0 && Ssh.IsConnected && !IsDisposed && !Disposing)
                    {
                        var nextEntry = PendingAlertQueue.Dequeue();
                        bool isIn = string.Equals(nextEntry.Direction, "In", StringComparison.OrdinalIgnoreCase);
                        if ((isIn && !Config.NotifyOnBlockedInbound) || (!isIn && !Config.NotifyOnBlockedOutbound)) continue;
                        await PromptQuickRuleAsync(nextEntry, null, PendingAlertQueue.Count);
                    }
                    if (Ssh.IsConnected)
                    {
                        var post = await Ssh.GetBlockedLogsAsync(60); MarkLogsSeen(post);
                        if (post.Count > 0) { DateTime maxP = post.Max(x => x.TimestampUtc); if (maxP > LastLogWatermarkUtc) LastLogWatermarkUtc = maxP; }
                    }
                }
                else if (!suppressedByFullscreen && !PromptOpen)
                {
                    MarkLogsSeen(logs);
                    if (logs.Count > 0) { DateTime maxT = logs.Max(x => x.TimestampUtc); if (maxT > LastLogWatermarkUtc) LastLogWatermarkUtc = maxT; }
                }
            }
            catch (Exception ex) { Utils.LogError("BackgroundTick", ex); }
            finally { TickRunning = false; }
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

        internal async Task PromptQuickRuleAsync(BlockLogEntry entry, Form? owner, int queuedOthersCount = 0)
        {
            if (PromptOpen || !EnsureUnlocked()) return;
            PromptOpen = true;
            try
            {
                using var dlg = new LinuxFwPromptForm(entry, Config, manualMode: owner != null, queuedOthersCount: queuedOthersCount);
                if (owner != null && !owner.IsDisposed && !owner.Disposing) dlg.ShowDialog(owner);
                else if (!IsDisposed && !Disposing) dlg.ShowDialog();
                else return;
                PromptCooldownUtc[LinuxRuleDiagnostics.GetDedupeKey(entry)] = DateTime.UtcNow.AddSeconds(60);
                if (dlg.Decision == PromptDecision.DismissAllQueued)
                {
                    while (PendingAlertQueue.Count > 0)
                        PromptCooldownUtc[LinuxRuleDiagnostics.GetDedupeKey(PendingAlertQueue.Dequeue())] = DateTime.UtcNow.AddSeconds(60);
                    return;
                }
                if (dlg.Decision == PromptDecision.Dismiss || !Ssh.IsConnected) return;

                var st = await Ssh.GetStatusAsync();
                string target = string.IsNullOrEmpty(dlg.TargetSubjectValue) ? entry.ExePath : dlg.TargetSubjectValue;
                string kind = !string.IsNullOrEmpty(entry.ExePath) || target.StartsWith("/") ? "Executable" : "Service";
                string proto = string.IsNullOrWhiteSpace(entry.Protocol) ? "tcp" : entry.Protocol.ToLowerInvariant();

                if (dlg.Decision == PromptDecision.QuickAllowPortDir && dlg.SelectedPort > 0)
                {
                    string dir = dlg.EventDirection;
                    st.Config.AppExceptions.Add(new AppException
                    {
                        SubjectKind = "Global",
                        Target = "*",
                        PolicyKind = "RuleList",
                        Rules = new List<GranularRule>
                        {
                            new()
                            {
                                Action = "Allow",
                                Direction = dir,
                                Protocol = proto,
                                LocalPorts = dir == "In" ? dlg.SelectedPort.ToString() : null,
                                RemotePorts = dir != "In" ? dlg.SelectedPort.ToString() : null,
                                Name = $"Quick Allow Port {dlg.SelectedPort}/{proto} ({dir})"
                            }
                        },
                        Comment = $"Quick Allow {dir} Port :{dlg.SelectedPort}"
                    });
                }
                else if (dlg.Decision == PromptDecision.QuickAllowIpDir && !string.IsNullOrEmpty(entry.RemoteIP))
                {
                    string dir = dlg.EventDirection;
                    st.Config.LanRules.Add(new LanIpRule
                    {
                        Address = entry.RemoteIP,
                        Protocol = "any",
                        InboundAction = dir == "In" ? "Allow" : "Default",
                        OutboundAction = dir == "Out" ? "Allow" : "Default",
                        Note = $"Quick Allow {dir} IP"
                    });
                }
                else if (dlg.Decision == PromptDecision.QuickBlockIpBoth && !string.IsNullOrEmpty(entry.RemoteIP))
                {
                    st.Config.LanRules.Add(new LanIpRule
                    {
                        Address = entry.RemoteIP,
                        Protocol = "any",
                        InboundAction = "Block",
                        OutboundAction = "Block",
                        Note = "Quick Block IP (IN & OUT)"
                    });
                }
                else if (dlg.Decision == PromptDecision.AllowAppIn && !string.IsNullOrEmpty(target))
                {
                    var ex = st.Config.AppExceptions.FirstOrDefault(x => string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase) && x.PolicyKind == "RuleList");
                    if (ex == null) { ex = new AppException { SubjectKind = kind, Target = target, PolicyKind = "RuleList", Rules = new List<GranularRule>(), Comment = "Inbound Allow App" }; st.Config.AppExceptions.Add(ex); }
                    ex.Rules ??= new List<GranularRule>();
                    ex.Rules.RemoveAll(r => string.Equals(r.Direction, "In", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(r.RemoteAddresses) && string.IsNullOrEmpty(r.LocalPorts));
                    ex.Rules.Add(new GranularRule { Action = "Allow", Direction = "In", Protocol = "tcpudp", Name = "Allow App Inbound (IN)" });
                }
                else if (dlg.Decision == PromptDecision.AllowAppOut && !string.IsNullOrEmpty(target))
                {
                    var ex = st.Config.AppExceptions.FirstOrDefault(x => string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase) && x.PolicyKind == "RuleList");
                    if (ex == null) { ex = new AppException { SubjectKind = kind, Target = target, PolicyKind = "RuleList", Rules = new List<GranularRule>(), Comment = "Outbound Allow App" }; st.Config.AppExceptions.Add(ex); }
                    ex.Rules ??= new List<GranularRule>();
                    ex.Rules.RemoveAll(r => string.Equals(r.Direction, "Out", StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(r.RemoteAddresses) && string.IsNullOrEmpty(r.RemotePorts));
                    ex.Rules.Add(new GranularRule { Action = "Allow", Direction = "Out", Protocol = "tcpudp", Name = "Allow App Outbound (OUT)" });
                }
                else if (dlg.Decision == PromptDecision.AllowApp5MinsDir && !string.IsNullOrEmpty(target))
                {
                    string dir = dlg.EventDirection;
                    st.Config.AppExceptions.Add(new AppException
                    {
                        SubjectKind = kind,
                        Target = target,
                        PolicyKind = "RuleList",
                        ExpiresAtUtc = DateTime.UtcNow.AddMinutes(5),
                        Rules = new List<GranularRule> { new() { Action = "Allow", Direction = dir, Protocol = "tcpudp", Name = $"Allow 5 mins ({dir})" } },
                        Comment = $"Allow {dir} 5 mins"
                    });
                }
                else if ((dlg.Decision == PromptDecision.BlockAppIn || dlg.Decision == PromptDecision.BlockAppOut) && !string.IsNullOrEmpty(target))
                {
                    string dir = dlg.Decision == PromptDecision.BlockAppIn ? "In" : "Out";
                    var ex = st.Config.AppExceptions.FirstOrDefault(x => string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase) && x.PolicyKind == "RuleList");
                    if (ex == null) { ex = new AppException { SubjectKind = kind, Target = target, PolicyKind = "RuleList", Rules = new List<GranularRule>(), Comment = $"Block {dir} App" }; st.Config.AppExceptions.Add(ex); }
                    ex.Rules ??= new List<GranularRule>();
                    ex.Rules.Insert(0, new GranularRule { Action = "Block", Direction = dir, Protocol = "any", Name = $"Block App ({dir})" });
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

        internal void ShowConnections()
        {
            if (OpenConnForm != null && !OpenConnForm.IsDisposed)
            {
                if (OpenConnForm.WindowState == FormWindowState.Minimized) OpenConnForm.WindowState = FormWindowState.Normal;
                OpenConnForm.Activate();
                return;
            }
            OpenConnForm = new RemoteConnectionsForm(this, Config, Ssh);
            OpenConnForm.FormClosed += (_, _) => { OpenConnForm?.Dispose(); OpenConnForm = null; };
            OpenConnForm.Show(this);
        }
        internal void ScheduleRefreshFromChild() { if (Ssh.IsConnected && !IsDisposed && !Disposing) _ = RefreshDashboardAsync(); }

        private async Task SetZonePolicyFromTrayAsync(string zoneKey, string pol)
        {
            if (!Ssh.IsConnected || !Ssh.IsAgentInstalled) return;
            int idx = pol == ZonePolicyHelper.BlockAll ? 1 : (pol == ZonePolicyHelper.AllowAll ? 2 : 0);
            switch (zoneKey)
            {
                case "NetIn": cmbPolNetIn.SelectedIndex = idx; break;
                case "LanIn": cmbPolLanIn.SelectedIndex = idx; break;
                case "NetOut": cmbPolNetOut.SelectedIndex = idx; break;
                case "LanOut": cmbPolLanOut.SelectedIndex = idx; break;
            }
            await Task.CompletedTask;
        }

        private async Task ApplyDirectionalNetworkBlocksAsync()
        {
            if (SuppressNetBlockSync || !Ssh.IsConnected || !Ssh.IsAgentInstalled || !EnsureUnlocked()) return;
            try
            {
                string IdxToPol(int i) => i switch { 1 => ZonePolicyHelper.BlockAll, 2 => ZonePolicyHelper.AllowAll, _ => ZonePolicyHelper.BlockWithExceptions };
                var st = await Ssh.GetStatusAsync();
                ZonePolicyHelper.Apply(
                    st.Config,
                    IdxToPol(cmbPolNetIn.SelectedIndex),
                    IdxToPol(cmbPolLanIn.SelectedIndex),
                    IdxToPol(cmbPolNetOut.SelectedIndex),
                    IdxToPol(cmbPolLanOut.SelectedIndex));
                await Ssh.PushServerConfigAsync(st.Config);
                await RefreshDashboardAsync();
                if (OpenInboundForm != null && !OpenInboundForm.IsDisposed) _ = OpenInboundForm.ReloadAsync();
                if (OpenOutboundForm != null && !OpenOutboundForm.IsDisposed) _ = OpenOutboundForm.ReloadAsync();
            }
            catch (Exception ex) { if (!IsDisposed && !Disposing) MessageBox.Show(this, ex.Message, "LinuxFW Controller"); }
        }

        internal void ShowInboundRules()
        {
            if (OpenInboundForm != null && !OpenInboundForm.IsDisposed)
            {
                if (OpenInboundForm.WindowState == FormWindowState.Minimized) OpenInboundForm.WindowState = FormWindowState.Normal;
                OpenInboundForm.Activate();
                return;
            }
            OpenInboundForm = new DirectionalRulesForm(this, Config, Ssh, "In");
            OpenInboundForm.FormClosed += (_, _) => { OpenInboundForm?.Dispose(); OpenInboundForm = null; if (Ssh.IsConnected) _ = RefreshDashboardAsync(); };
            OpenInboundForm.Show(this);
        }

        internal void ShowOutboundRules()
        {
            if (OpenOutboundForm != null && !OpenOutboundForm.IsDisposed)
            {
                if (OpenOutboundForm.WindowState == FormWindowState.Minimized) OpenOutboundForm.WindowState = FormWindowState.Normal;
                OpenOutboundForm.Activate();
                return;
            }
            OpenOutboundForm = new DirectionalRulesForm(this, Config, Ssh, "Out");
            OpenOutboundForm.FormClosed += (_, _) => { OpenOutboundForm?.Dispose(); OpenOutboundForm = null; if (Ssh.IsConnected) _ = RefreshDashboardAsync(); };
            OpenOutboundForm.Show(this);
        }

        internal void ShowRulesManager(int tab = 0, Form? owner = null) { using var f = new LinuxFwManagerForm(this, Config, Ssh, tab); f.ShowDialog(owner ?? this); if (Ssh.IsConnected) _ = RefreshDashboardAsync(); }
        internal void ShowLanManager(Form? owner = null) { using var f = new LanManagerForm(this, Config, Ssh); f.ShowDialog(owner ?? this); if (Ssh.IsConnected) _ = RefreshDashboardAsync(); }
        internal async Task OpenSmartNativeManagerAsync()
        {
            if (!Ssh.IsConnected) return;
            try
            {
                var st = await Ssh.GetStatusAsync();
                if (!st.UfwInstalled && !st.FirewalldInstalled)
                {
                    await PromptAndSetupNativeFirewallAsync(st);
                    st = await Ssh.GetStatusAsync();
                }
                if (st.UfwInstalled && st.FirewalldInstalled)
                {
                    var menu = new ContextMenuStrip();
                    menu.Items.Add(Utils.T("Open UFW Manager...", "Mở Quản lý UFW..."), null, (_, _) => ShowUfwManager());
                    menu.Items.Add(Utils.T("Open firewalld Manager...", "Mở Quản lý firewalld..."), null, (_, _) => ShowFirewalldManager());
                    menu.Show(btnTileNativeFw, new Point(0, btnTileNativeFw.Height));
                }
                else if (st.FirewalldInstalled) ShowFirewalldManager();
                else if (st.UfwInstalled) ShowUfwManager();
            }
            catch (Exception ex) { if (!IsDisposed && !Disposing) MessageBox.Show(this, ex.Message, "LinuxFW Controller"); }
        }
        internal void ShowUfwManager() { using var f = new UfwManagerForm(Config, Ssh, AgentInstalled); f.ShowDialog(this); if (Ssh.IsConnected) _ = RefreshDashboardAsync(); }
        internal void ShowFirewalldManager() { using var f = new FirewalldManagerForm(Config, Ssh, AgentInstalled); f.ShowDialog(this); if (Ssh.IsConnected) _ = RefreshDashboardAsync(); }
        internal void ShowHistory()
        {
            if (OpenHistForm != null && !OpenHistForm.IsDisposed)
            {
                if (OpenHistForm.WindowState == FormWindowState.Minimized) OpenHistForm.WindowState = FormWindowState.Normal;
                OpenHistForm.Activate();
                return;
            }
            OpenHistForm = new RemoteHistoryForm(this, Config, Ssh);
            OpenHistForm.FormClosed += (_, _) => { OpenHistForm?.Dispose(); OpenHistForm = null; };
            OpenHistForm.Show(this);
        }
        internal void ShowStatistics()
        {
            if (OpenStatForm != null && !OpenStatForm.IsDisposed)
            {
                if (OpenStatForm.WindowState == FormWindowState.Minimized) OpenStatForm.WindowState = FormWindowState.Normal;
                OpenStatForm.Activate();
                return;
            }
            OpenStatForm = new RemoteStatisticsForm(Config, Ssh);
            OpenStatForm.FormClosed += (_, _) => { OpenStatForm?.Dispose(); OpenStatForm = null; };
            OpenStatForm.Show(this);
        }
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
            SyncNotifyToggles();
            if (f.BackupRestored || f.AppearanceChanged)
            {
                if (MessageBox.Show(this, Utils.T("Restart LinuxFW Controller now to apply changes?", "Khởi động lại LinuxFW Controller ngay để áp dụng?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                { Program.RestartOnQuit = true; SuppressExit = true; Close(); }
            }
        }
    }
}
