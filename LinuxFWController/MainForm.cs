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
        private readonly Button btnConnect, btnDisconnect, btnDeployAgent, btnUninstallAgent, btnModeNormal, btnModeLanOnly, btnModeBlockAll, btnModeDisable, btnSnoozeCancel;
        private readonly Label lblConnBadge, lblServerMeta, lblModeState, lblBandwidth;
        private readonly System.Windows.Forms.Timer BgTimer;

        private DateTime? SnoozeUntilUtc;
        private string SnoozeRestoreMode = "Normal";
        private DateTime LastLogWatermarkUtc = DateTime.UtcNow.AddMinutes(-2);
        private readonly HashSet<string> SeenLogIds = new(StringComparer.Ordinal);
        private readonly Queue<string> SeenLogOrder = new();
        private readonly Dictionary<string, DateTime> PromptCooldownUtc = new(StringComparer.OrdinalIgnoreCase);
        private bool PromptOpen, SuppressExit, SubSyncInProgress;

        public MainForm(AppConfig cfg)
        {
            Config = cfg;
            this.Text = "LinuxFW Controller (Per-App Linux Firewall over SSH)";
            this.Icon = AppIcons.ShieldGrey;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.ClientSize = new Size(760, 474);
            this.MinimumSize = new Size(680, 460);

            var grpHost = new GroupBox { Text = Utils.T("Linux SSH Host (Ubuntu / Debian / Oracle Linux)", "Máy chủ Linux (Ubuntu / Debian / Oracle Linux)"), Location = new Point(12, 10), Size = new Size(736, 86), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            cmbHost = new ComboBox { Location = new Point(12, 24), Width = 230, DropDownStyle = ComboBoxStyle.DropDownList };
            btnConnect = new Button { Text = Utils.T("Connect", "Kết nối"), Location = new Point(248, 23), Size = new Size(80, 26) };
            btnConnect.Click += async (_, _) => await ConnectActiveHostAsync();
            btnDisconnect = new Button { Text = Utils.T("Disconnect", "Ngắt SSH"), Location = new Point(332, 23), Size = new Size(80, 26), Enabled = false };
            btnDisconnect.Click += async (_, _) => await DisconnectHostAsync();
            var btnAddHost = new Button { Text = Utils.T("Add...", "Thêm..."), Location = new Point(416, 23), Size = new Size(66, 26) };
            btnAddHost.Click += (_, _) => AddHost();
            var btnEditHost = new Button { Text = Utils.T("Edit...", "Sửa..."), Location = new Point(486, 23), Size = new Size(66, 26) };
            btnEditHost.Click += (_, _) => EditHost();
            var btnFleet = new Button { Text = Utils.T("Fleet Sync...", "Đa máy chủ..."), Location = new Point(444, 52), Size = new Size(108, 26) };
            btnFleet.Click += (_, _) => ShowFleet();
            btnDeployAgent = new Button { Text = Utils.T("Install / Update linuxfw", "Cài / Cập nhật linuxfw"), Location = new Point(558, 22), Size = new Size(166, 26), Enabled = false, Image = AppIcons.RefreshBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnDeployAgent.Click += async (_, _) => await DeployAgentAsync();
            btnUninstallAgent = new Button { Text = Utils.T("Uninstall linuxfw...", "Gỡ linuxfw..."), Location = new Point(558, 52), Size = new Size(166, 26), Enabled = false, Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnUninstallAgent.Click += async (_, _) => await UninstallAgentAsync();

            lblConnBadge = new Label { Text = Utils.T("Status: Disconnected", "Trạng thái: Chưa kết nối"), Location = new Point(12, 57), Width = 230, AutoEllipsis = true };
            lblServerMeta = new Label { Text = "", Location = new Point(248, 57), Width = 190, AutoEllipsis = true };
            grpHost.Controls.AddRange(new Control[] { cmbHost, btnConnect, btnDisconnect, btnAddHost, btnEditHost, btnFleet, btnDeployAgent, btnUninstallAgent, lblConnBadge, lblServerMeta });

            var grpMode = new GroupBox { Text = Utils.T("LinuxFW Per-App Mode && Bandwidth", "Chế độ Tường lửa LinuxFW && Băng thông"), Location = new Point(12, 104), Size = new Size(736, 132), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            lblModeState = new Label { Text = Utils.T("LinuxFW: Disconnected", "LinuxFW: Chưa kết nối"), Font = new Font(this.Font, FontStyle.Bold), Location = new Point(14, 24), Size = new Size(440, 20) };
            lblBandwidth = new Label { Text = "Up: - | Down: -", Location = new Point(460, 24), Size = new Size(260, 20), TextAlign = ContentAlignment.MiddleRight };

            btnModeNormal = new Button { Text = Utils.T("Normal (Per-App)", "Normal (Theo App)"), Location = new Point(14, 54), Size = new Size(172, 34), Image = AppIcons.ShieldGreenBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnModeNormal.Click += async (_, _) => await SwitchModeAsync("Normal");
            btnModeLanOnly = new Button { Text = Utils.T("LAN Only", "Chỉ LAN (Chặn Net)"), Location = new Point(194, 54), Size = new Size(165, 34) };
            btnModeLanOnly.Click += async (_, _) => await SwitchModeAsync("LanOnly");
            btnModeBlockAll = new Button { Text = Utils.T("Block All (Keep SSH)", "Chặn tất cả (Giữ SSH)"), Location = new Point(367, 54), Size = new Size(175, 34), Image = AppIcons.ShieldRedBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnModeBlockAll.Click += async (_, _) => await SwitchModeAsync("BlockAll");
            btnModeDisable = new Button { Text = Utils.T("Disable (Restore Native)", "Tắt (Khôi phục UFW/FWD)"), Location = new Point(550, 54), Size = new Size(170, 34) };
            btnModeDisable.Click += async (_, _) => await SwitchModeAsync("Disabled");

            var btnSnooze = new Button { Text = Utils.T("Snooze ▾", "Tạm tắt ▾"), Location = new Point(14, 96), Size = new Size(118, 26) };
            var ctxSnooze = new ContextMenuStrip();
            ctxSnooze.Items.Add(Utils.T("Disable 5 mins (Auto-Restore)", "Tạm tắt 5 phút (Tự bật lại)"), null, async (_, _) => await StartSnoozeAsync(5));
            ctxSnooze.Items.Add(Utils.T("Disable 15 mins (Auto-Restore)", "Tạm tắt 15 phút (Tự bật lại)"), null, async (_, _) => await StartSnoozeAsync(15));
            ctxSnooze.Items.Add(Utils.T("Learning Mode 15 mins", "Chế độ Học (Learning) 15 phút"), null, async (_, _) => await StartSnoozeAsync(15, "Learning"));
            btnSnooze.Click += (_, _) => ctxSnooze.Show(btnSnooze, new Point(0, btnSnooze.Height));
            btnSnoozeCancel = new Button { Text = Utils.T("Cancel Snooze", "Hủy hẹn giờ"), Location = new Point(138, 96), Size = new Size(96, 26), Enabled = false };
            btnSnoozeCancel.Click += async (_, _) => { SnoozeUntilUtc = null; btnSnoozeCancel.Enabled = false; await SwitchModeAsync(SnoozeRestoreMode); };
            var btnModeAllowOut = new Button { Text = Utils.T("Allow Out & Block In", "Mở chiều ra và chặn chiều vào"), Location = new Point(240, 96), Size = new Size(216, 26) };
            btnModeAllowOut.Click += async (_, _) => await SwitchModeAsync("AllowOutgoing");
            var btnLearn = new Button { Text = Utils.T("Learning Mode", "Chế độ Học App"), Location = new Point(462, 96), Size = new Size(134, 26) };
            btnLearn.Click += async (_, _) => await SwitchModeAsync("Learning");
            var btnRefresh = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(602, 96), Size = new Size(118, 26) };
            btnRefresh.Click += async (_, _) => await RefreshDashboardAsync();
            grpMode.Controls.AddRange(new Control[] { lblModeState, lblBandwidth, btnModeNormal, btnModeLanOnly, btnModeBlockAll, btnModeDisable, btnSnooze, btnSnoozeCancel, btnModeAllowOut, btnLearn, btnRefresh });

            var grpActions = new GroupBox { Text = Utils.T("Management Consoles", "Bảng điều khiển chức năng"), Location = new Point(12, 246), Size = new Size(736, 184), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            Button MakeTile(string text, int x, int y, EventHandler act) { var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(228, 42), UseVisualStyleBackColor = true }; b.Click += act; return b; }
            grpActions.Controls.Add(MakeTile(Utils.T("Show Connections (Per-App)", "Xem kết nối (Theo App / PID)"), 14, 24, (_, _) => ShowConnections()));
            grpActions.Controls.Add(MakeTile(Utils.T("App Rules && Firewall Manager", "Quản lý Quy tắc App && Chặn"), 254, 24, (_, _) => ShowRulesManager()));
            grpActions.Controls.Add(MakeTile(Utils.T("Blocked History (Per-App)", "Lịch sử chặn (Theo App)"), 494, 24, (_, _) => ShowHistory()));
            grpActions.Controls.Add(MakeTile(Utils.T("Traffic && App Statistics", "Thống kê chặn App && Băng thông"), 14, 76, (_, _) => ShowStatistics()));
            grpActions.Controls.Add(MakeTile(Utils.T("Scheduled App Rules", "Lên lịch Chặn / Mở App"), 254, 76, (_, _) => ShowSchedules()));
            grpActions.Controls.Add(MakeTile(Utils.T("Blocklists && URL Feeds", "Soạn Blocklists && URL Feeds"), 494, 76, (_, _) => ShowBlocklists()));
            grpActions.Controls.Add(MakeTile(Utils.T("Settings...", "Cài đặt..."), 14, 128, (_, _) => ShowSettings()));
            grpActions.Controls.Add(MakeTile(Utils.T("Minimize to System Tray", "Thu gọn xuống khay hệ thống"), 254, 128, (_, _) => Hide()));
            grpActions.Controls.Add(MakeTile(Utils.T("Exit LinuxFW Controller", "Thoát hoàn toàn"), 494, 128, async (_, _) => await ExitApplicationAsync()));

            var lblFoot = new Label { Text = Utils.T($"Portable Data: {AppPaths.DataPath}", $"Dữ liệu Portable: {AppPaths.DataPath}"), Location = new Point(12, 442), Size = new Size(736, 20), Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };
            Controls.AddRange(new Control[] { grpHost, grpMode, grpActions, lblFoot });

            TrayMenu = new ContextMenuStrip();
            TrayMenu.Items.Add(Utils.T("Open Dashboard", "Mở Bảng điều khiển"), null, (_, _) => { Show(); WindowState = FormWindowState.Normal; Activate(); });
            TrayMenu.Items.Add(new ToolStripSeparator());
            TrayMenu.Items.Add("Mode: Normal", null, async (_, _) => await SwitchModeAsync("Normal"));
            TrayMenu.Items.Add(Utils.T("Mode: Allow Out & Block In", "Chế độ: Mở chiều ra và chặn chiều vào"), null, async (_, _) => await SwitchModeAsync("AllowOutgoing"));
            TrayMenu.Items.Add("Mode: Learning", null, async (_, _) => await SwitchModeAsync("Learning"));
            TrayMenu.Items.Add("Mode: BlockAll", null, async (_, _) => await SwitchModeAsync("BlockAll"));
            TrayMenu.Items.Add(Utils.T("Disable LinuxFW (Restore UFW/firewalld)", "Tắt LinuxFW (Khôi phục UFW/firewalld)"), null, async (_, _) => await SwitchModeAsync("Disabled"));
            TrayMenu.Items.Add(Utils.T("Restore Initial Config (Pre-Session)", "Khôi phục cấu hình ban đầu"), null, async (_, _) => await RestoreInitialAsync());
            TrayMenu.Items.Add(Utils.T("Import Rules from UFW / firewalld...", "Nhập quy tắc từ UFW / firewalld..."), null, async (_, _) => { if (Ssh.IsConnected) { var msg = await Ssh.ImportNativeRulesAsync(); await RefreshDashboardAsync(); MessageBox.Show(this, msg, "LinuxFW"); } });
            TrayMenu.Items.Add(Utils.T("Uninstall linuxfw on Linux...", "Gỡ linuxfw khỏi Linux..."), null, async (_, _) => await UninstallAgentAsync());
            TrayMenu.Items.Add(new ToolStripSeparator());
            TrayMenu.Items.Add(Utils.T("Show Connections...", "Xem kết nối..."), null, (_, _) => ShowConnections());
            TrayMenu.Items.Add(Utils.T("App Rules Manager...", "Quản lý Quy tắc App..."), null, (_, _) => ShowRulesManager());
            TrayMenu.Items.Add(Utils.T("Multi-Host Fleet & Sync...", "Quản lý Đa máy chủ..."), null, (_, _) => ShowFleet());
            TrayMenu.Items.Add(Utils.T("Blocked History...", "Lịch sử chặn..."), null, (_, _) => ShowHistory());
            TrayMenu.Items.Add(Utils.T("Settings...", "Cài đặt..."), null, (_, _) => ShowSettings());
            TrayMenu.Items.Add(Utils.T("Exit", "Thoát"), null, async (_, _) => await ExitApplicationAsync());

            Tray = new NotifyIcon { Icon = AppIcons.ShieldGrey, Visible = true, Text = "LinuxFW Controller (Disconnected)", ContextMenuStrip = TrayMenu };
            Tray.DoubleClick += (_, _) => { Show(); WindowState = FormWindowState.Normal; Activate(); };

            this.FormClosing += (_, e) =>
            {
                if (!SuppressExit && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); return; }
                BgTimer.Stop(); BgTimer.Dispose(); Tray.Visible = false; Tray.Dispose(); Ssh.Dispose();
            };

            BgTimer = new System.Windows.Forms.Timer { Interval = 4000 };
            BgTimer.Tick += async (_, _) => await BackgroundTickAsync();
            BgTimer.Start();

            ReloadHosts();
            Utils.ApplyTheme(this, cfg);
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

        private async Task ConnectActiveHostAsync()
        {
            var host = Config.GetActiveHost();
            if (host == null) { AddHost(); host = Config.GetActiveHost(); }
            if (host == null) return;

            btnConnect.Enabled = false;
            lblConnBadge.Text = Utils.T("Connecting SSH...", "Đang kết nối SSH...");
            try
            {
                await Ssh.ConnectAsync(host);
                btnDisconnect.Enabled = true; btnDeployAgent.Enabled = true;
                lblConnBadge.Text = Utils.T($"Connected: {host.Host}", $"Đã kết nối: {host.Host}");

                bool installed = await Ssh.IsAgentInstalledAsync();
                btnUninstallAgent.Enabled = installed;
                if (!installed)
                {
                    if (MessageBox.Show(this,
                        Utils.T($"linuxfw daemon is not installed on {host.Host}.\n\nInstall linuxfw now (supports Ubuntu / Debian / Oracle Linux, keeps SSH port {host.ProtectedSshPort} open)?",
                                $"Chưa cài dịch vụ linuxfw trên {host.Host}.\n\nCài đặt linuxfw ngay bây giờ (hỗ trợ Ubuntu / Debian / Oracle Linux, giữ mở cổng SSH {host.ProtectedSshPort})?"),
                        "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                    {
                        await DeployAgentAsync();
                    }
                    else
                    {
                        lblModeState.Text = Utils.T("linuxfw not installed on Linux", "Chưa cài linuxfw trên Linux");
                        return;
                    }
                }

                await Ssh.CaptureInitialSnapshotAsync();
                await RefreshDashboardAsync();
                var initLogs = await Ssh.GetBlockedLogsAsync(150);
                MarkLogsSeen(initLogs);
                if (initLogs.Count > 0) LastLogWatermarkUtc = initLogs.Max(l => l.TimestampUtc);
                if (Config.HistoryRetentionDays > 0) RemoteHistoryStore.PruneOlderThanDays(host.Id, Config.HistoryRetentionDays);
            }
            catch (Exception ex) { lblConnBadge.Text = "Connection failed"; MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { if (!IsDisposed) btnConnect.Enabled = !Ssh.IsConnected; }
        }

        private async Task DeployAgentAsync()
        {
            if (!Ssh.IsConnected) return;
            btnDeployAgent.Enabled = false;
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
                await RefreshDashboardAsync();
                MessageBox.Show(this, Utils.T("linuxfw installed and running!", "Đã cài và bật linuxfw thành công!"), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { if (!IsDisposed) btnDeployAgent.Enabled = Ssh.IsConnected; }
        }

        private async Task UninstallAgentAsync()
        {
            if (!Ssh.IsConnected || !EnsureUnlocked()) return;
            if (MessageBox.Show(this, Utils.T("Uninstall linuxfw daemon from this Linux host and restore previous UFW / firewalld?", "Gỡ bỏ dịch vụ linuxfw khỏi máy chủ Linux này và khôi phục lại UFW / firewalld cũ?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                return;
            try
            {
                await Ssh.UninstallAgentAsync();
                btnUninstallAgent.Enabled = false;
                lblServerMeta.Text = Utils.T("linuxfw not installed", "Chưa cài linuxfw trên Linux");
                lblBandwidth.Text = "Up: - | Down: -";
                lblModeState.Text = Utils.T("linuxfw uninstalled (UFW/firewalld restored)", "Đã gỡ linuxfw (Đã khôi phục UFW/firewalld)");
                this.Icon = AppIcons.ShieldGrey; Tray.Icon = AppIcons.ShieldGrey;
                MessageBox.Show(this, Utils.T("linuxfw removed and prior firewall restored.", "Đã gỡ linuxfw và khôi phục tường lửa gốc."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        }

        private async Task RefreshDashboardAsync()
        {
            if (!Ssh.IsConnected) return;
            try
            {
                var st = await Ssh.GetStatusAsync();
                await Ssh.SampleBandwidthOnlyAsync();
                if (IsDisposed) return;
                string nativeDesc = string.IsNullOrEmpty(st.NativeFirewall) ? "" : $" | {(st.NativeTakenOver ? "Replaced" : "Native")}: {st.NativeFirewall}";
                lblServerMeta.Text = $"{st.OSPrettyName} ({st.SELinuxMode}) | linuxfw {st.DaemonVersion}{nativeDesc}";
                lblModeState.Text = Utils.T($"LinuxFW: {st.Mode} | NFQ: {(st.NfQueueActive ? "ON" : "OFF")} | {st.AppExceptionsCount} App Rules",
                                            $"LinuxFW: {st.Mode} | NFQUEUE: {(st.NfQueueActive ? "BẬT" : "TẮT")} | {st.AppExceptionsCount} quy tắc App");
                lblBandwidth.Text = $"Up: {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} | Down: {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}";
                Icon ic = st.Mode switch { "Normal" => AppIcons.ShieldGreen, "BlockAll" => AppIcons.ShieldRed, "LanOnly" => AppIcons.ShieldYellow, "Learning" => AppIcons.ShieldBlue, _ => AppIcons.ShieldGrey };
                this.Icon = ic; Tray.Icon = ic;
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
            try { await Ssh.SetModeAsync(mode); await RefreshDashboardAsync(); }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller"); }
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

        private void DisconnectHost()
        {
            Ssh.Disconnect(); SeenLogIds.Clear(); SeenLogOrder.Clear(); PromptCooldownUtc.Clear();
            btnConnect.Enabled = true; btnDisconnect.Enabled = false; btnDeployAgent.Enabled = false; btnUninstallAgent.Enabled = false;
            lblConnBadge.Text = Utils.T("Status: Disconnected", "Trạng thái: Chưa kết nối");
            lblModeState.Text = Utils.T("LinuxFW: Disconnected", "LinuxFW: Chưa kết nối");
            this.Icon = AppIcons.ShieldGrey; Tray.Icon = AppIcons.ShieldGrey;
        }

        private async Task BackgroundTickAsync()
        {
            if (!Ssh.IsConnected) return;
            try
            {
                await Ssh.SampleBandwidthOnlyAsync();
                if (!IsDisposed) lblBandwidth.Text = $"Up: {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} | Down: {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}";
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
                if (owner != null) dlg.ShowDialog(owner); else dlg.ShowDialog();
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
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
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
        internal void ShowRulesManager(int tab = 0) { using var f = new LinuxFwManagerForm(this, Config, Ssh, tab); f.ShowDialog(this); _ = RefreshDashboardAsync(); }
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
