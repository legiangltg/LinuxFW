using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class MultiHostFleetForm : Form
    {
        private sealed class SourceChoice
        {
            public SshHostProfile? Profile { get; }
            public bool UseActiveConnection { get; }
            private readonly string Label;
            public SourceChoice(string label, bool useActive, SshHostProfile? prof = null)
            {
                Label = label; UseActiveConnection = useActive; Profile = prof;
            }
            public override string ToString() => Label;
        }

        private readonly AppConfig Config;
        private readonly SshLinuxFwClient ActiveSsh;
        private readonly Func<string, Task>? SelectActiveHostCallback;
        private readonly ListView lvFleet;
        private readonly ComboBox cmbSource, cmbBatchMode;
        private readonly CheckBox chkApps, chkLan, chkDocker, chkBlocklists, chkSched, chkSec, chkKeepSshMode;
        private readonly Button btnCheckAll, btnDeployBatch, btnApplyMode, btnSync, btnCancelOp;
        private readonly ProgressBar pbFleet;
        private readonly Label lblFleetProgress;
        private readonly TextBox txtLog;
        private readonly bool IsDark;
        private CancellationTokenSource? OpCts;

        public MultiHostFleetForm(AppConfig cfg, SshLinuxFwClient activeSsh, Func<string, Task>? onSelectHostConnect = null)
        {
            Config = cfg;
            ActiveSsh = activeSsh;
            SelectActiveHostCallback = onSelectHostConnect;
            IsDark = Utils.IsDarkModeActive(cfg);

            this.Text = Utils.T("Multi-Host Fleet Monitor & Batch Sync - LinuxFW", "Quản lý Đa máy chủ Linux & Đồng bộ cấu hình - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1020, 650);
            this.MinimumSize = new Size(860, 560);
            this.KeyPreview = true;
            this.KeyDown += (_, e) => { if (e.KeyCode == Keys.F5 && OpCts == null) { e.Handled = true; _ = RefreshFleetAsync(); } };
            this.FormClosing += (_, _) => { try { OpCts?.Cancel(); } catch { } };

            var lblTop = new Label
            {
                Text = Utils.T("Check health/bandwidth across all saved Linux SSH hosts (direct or via Bastion/Jump Host), install/update linuxfw, or push unified rules.",
                               "Kiểm tra trạng thái/băng thông toàn bộ máy chủ Linux đã lưu (trực tiếp hoặc qua SSH Jump Host), cài đặt hàng loạt hoặc đồng bộ bộ quy tắc chuẩn."),
                Location = new Point(12, 10),
                Size = new Size(996, 20),
                AutoEllipsis = true
            };

            lvFleet = new ListView
            {
                Location = new Point(12, 34),
                Size = new Size(996, 248),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                View = View.Details,
                CheckBoxes = true,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false
            };
            Utils.SetDoubleBuffering(lvFleet, true);
            ListViewSortHelper.Attach(lvFleet);
            lvFleet.Columns.Add(Utils.T("Profile / SSH Host", "Tên máy / SSH Host"), 245);
            lvFleet.Columns.Add(Utils.T("SSH Status", "Trạng thái SSH"), 130);
            lvFleet.Columns.Add(Utils.T("OS / linuxfw", "Hệ điều hành / linuxfw"), 195);
            lvFleet.Columns.Add(Utils.T("Mode", "Chế độ"), 100);
            lvFleet.Columns.Add(Utils.T("Rules (App/LAN/Docker/Ping)", "Quy tắc (App/LAN/Docker/Ping)"), 195);
            lvFleet.Columns.Add(Utils.T("Bandwidth (Up / Down)", "Băng thông (Gửi / Tải)"), 125);

            var grpOps = new GroupBox
            {
                Text = Utils.T("Fleet Operations & Rule Synchronization", "Thao tác hàng loạt & Đồng bộ cấu hình"),
                Location = new Point(12, 290),
                Size = new Size(996, 200),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            var tlpOps = new TableLayoutPanel
            {
                Dock = DockStyle.Fill,
                Padding = new Padding(8, 4, 8, 4),
                ColumnCount = 1,
                RowCount = 4,
                BackColor = Color.Transparent
            };
            tlpOps.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            tlpOps.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            tlpOps.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            tlpOps.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            tlpOps.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            var flpTop = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, Margin = new Padding(0, 0, 0, 4) };
            btnCheckAll = new Button { Text = Utils.T("Check All Servers", "Kiểm tra trạng thái"), Size = new Size(168, 28), Margin = new Padding(0, 0, 6, 4), Image = AppIcons.RefreshBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnCheckAll.Click += async (_, _) => await RefreshFleetAsync();

            var btnSelAll = new Button { Text = Utils.T("Select All", "Chọn tất cả"), Size = new Size(92, 28), Margin = new Padding(0, 0, 4, 4) };
            btnSelAll.Click += (_, _) => { foreach (ListViewItem li in lvFleet.Items) li.Checked = true; };

            var btnSelNone = new Button { Text = Utils.T("Select None", "Bỏ chọn"), Size = new Size(82, 28), Margin = new Padding(0, 0, 8, 4) };
            btnSelNone.Click += (_, _) => { foreach (ListViewItem li in lvFleet.Items) li.Checked = false; };

            btnDeployBatch = new Button { Text = Utils.T("Batch Install/Update linuxfw", "Cài/Cập nhật linuxfw"), Size = new Size(192, 28), Margin = new Padding(0, 0, 8, 4) };
            btnDeployBatch.Click += async (_, _) => await BatchInstallAsync();

            cmbBatchMode = new ComboBox { Width = 148, DropDownStyle = ComboBoxStyle.DropDownList, Margin = new Padding(0, 3, 6, 4) };
            cmbBatchMode.Items.AddRange(new object[] { "Normal", "AllowOutgoing", "LanOnly", "Learning", "BlockAll", "Disabled" });
            cmbBatchMode.SelectedIndex = 0;

            btnApplyMode = new Button { Text = Utils.T("Apply Mode (Checked)", "Đổi Mode (đã tích)"), Size = new Size(168, 28), Margin = new Padding(0, 0, 0, 4) };
            btnApplyMode.Click += async (_, _) => await BatchSetModeAsync();
            flpTop.Controls.AddRange(new Control[] { btnCheckAll, btnSelAll, btnSelNone, btnDeployBatch, cmbBatchMode, btnApplyMode });

            var flpSrc = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, Margin = new Padding(0, 2, 0, 2) };
            flpSrc.Controls.Add(new Label { Text = Utils.T("Rule Source:", "Nguồn cấu hình:"), AutoSize = true, Margin = new Padding(0, 6, 6, 2) });
            cmbSource = new ComboBox { Width = 330, DropDownStyle = ComboBoxStyle.DropDownList, Margin = new Padding(0, 2, 14, 2) };
            chkKeepSshMode = new CheckBox { Text = Utils.T("Keep each target host's Safe SSH Port & Mode", "Giữ nguyên cổng SSH bảo vệ & Mode riêng từng máy đích"), AutoSize = true, Checked = true, Margin = new Padding(0, 5, 0, 2) };
            flpSrc.Controls.AddRange(new Control[] { cmbSource, chkKeepSshMode });

            var flpChecks = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, Margin = new Padding(0, 2, 0, 4) };
            chkApps = new CheckBox { Text = Utils.T("App & Port Rules", "Quy tắc App & Cổng"), AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkLan = new CheckBox { Text = "IP / LAN / GeoIP", AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkDocker = new CheckBox { Text = Utils.T("Docker Rules", "Quy tắc Docker"), AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkBlocklists = new CheckBox { Text = "Blocklists (+/etc/hosts)", AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkSched = new CheckBox { Text = Utils.T("Schedules", "Lịch trình"), AutoSize = true, Checked = true, Margin = new Padding(0, 2, 12, 2) };
            chkSec = new CheckBox { Text = Utils.T("Ping / Auto-Ban / Webhook / Kernel", "Ping / Auto-Ban / Webhook / Kernel"), AutoSize = true, Checked = false, Margin = new Padding(0, 2, 0, 2) };
            flpChecks.Controls.AddRange(new Control[] { chkApps, chkLan, chkDocker, chkBlocklists, chkSched, chkSec });

            var flpBottom = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true, Margin = new Padding(0) };
            btnSync = new Button { Text = Utils.T("Sync Checked Sections to Selected Target Servers", "Đồng bộ các mục đã chọn sang các máy chủ đã tích"), Size = new Size(390, 32), Margin = new Padding(0, 0, 10, 0), Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnSync.Click += async (_, _) => await BatchSyncAsync();

            var btnOpenHost = new Button { Text = Utils.T("Connect Selected Host in Dashboard", "Chuyển điều khiển máy đang chọn"), Size = new Size(270, 32), Margin = new Padding(0), Enabled = SelectActiveHostCallback != null };
            btnOpenHost.Click += async (_, _) => await ConnectHighlightedHostAsync();
            flpBottom.Controls.AddRange(new Control[] { btnSync, btnOpenHost });

            tlpOps.Controls.Add(flpTop, 0, 0);
            tlpOps.Controls.Add(flpSrc, 0, 1);
            tlpOps.Controls.Add(flpChecks, 0, 2);
            tlpOps.Controls.Add(flpBottom, 0, 3);
            grpOps.Controls.Add(tlpOps);

            txtLog = new TextBox
            {
                Location = new Point(12, 498),
                Size = new Size(996, 102),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 8.75f)
            };

            pbFleet = new ProgressBar { Location = new Point(12, 614), Size = new Size(220, 18), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Visible = false };
            lblFleetProgress = new Label { Location = new Point(240, 614), Size = new Size(560, 20), Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };
            btnCancelOp = new Button { Text = Utils.T("Stop", "Dừng"), Location = new Point(814, 608), Size = new Size(92, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right, Enabled = false };
            btnCancelOp.Click += (_, _) => { try { OpCts?.Cancel(); btnCancelOp.Enabled = false; lblFleetProgress.Text = Utils.T("Cancelling...", "Đang dừng..."); } catch { } };
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(914, 608), Size = new Size(94, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { lblTop, lvFleet, grpOps, txtLog, pbFleet, lblFleetProgress, btnCancelOp, btnClose });
            Utils.ApplyTheme(this, cfg, lvFleet);

            PopulateInitialRows();
            if (Config.Hosts.Count == 0)
                lblFleetProgress.Text = Utils.T("No saved SSH servers yet — add a host from Dashboard first.", "Chưa có máy chủ SSH nào — hãy thêm máy chủ ở màn hình chính.");
        }

        private void PopulateInitialRows()
        {
            lvFleet.Items.Clear();
            cmbSource.Items.Clear();
            string? activeId = ActiveSsh.IsConnected ? ActiveSsh.CurrentProfile?.Id : Config.GetActiveHost()?.Id;
            if (ActiveSsh.IsConnected && ActiveSsh.CurrentProfile != null)
                cmbSource.Items.Add(new SourceChoice(Utils.T($"Current Connected ({ActiveSsh.CurrentProfile.Name})", $"Máy đang kết nối ({ActiveSsh.CurrentProfile.Name})"), true, ActiveSsh.CurrentProfile));

            foreach (var h in Config.Hosts)
            {
                bool isActive = string.Equals(h.Id, activeId, StringComparison.Ordinal);
                var li = new ListViewItem(new[]
                {
                    h.ToString(),
                    isActive && ActiveSsh.IsConnected ? Utils.T("Connected", "Đang kết nối") : Utils.T("Idle", "Chờ kiểm tra"),
                    string.IsNullOrEmpty(h.LastOsSummary) ? "-" : h.LastOsSummary,
                    "-",
                    "-",
                    "-"
                }) { Tag = h, Checked = !isActive };
                lvFleet.Items.Add(li);
                cmbSource.Items.Add(new SourceChoice(h.ToString(), false, h));
            }
            if (cmbSource.Items.Count > 0) cmbSource.SelectedIndex = 0;
        }

        private List<ListViewItem> GetCheckedHostItems()
        {
            var items = new List<ListViewItem>();
            foreach (ListViewItem li in lvFleet.CheckedItems)
                if (li.Tag is SshHostProfile) items.Add(li);
            return items;
        }

        private CancellationToken BeginBusy(int totalSteps, string statusPrefix)
        {
            OpCts?.Dispose();
            OpCts = new CancellationTokenSource();
            UseWaitCursor = true;
            btnCheckAll.Enabled = btnDeployBatch.Enabled = btnApplyMode.Enabled = btnSync.Enabled = false;
            btnCancelOp.Enabled = true;
            pbFleet.Minimum = 0;
            pbFleet.Maximum = Math.Max(1, totalSteps);
            pbFleet.Value = 0;
            pbFleet.Visible = totalSteps > 0;
            lblFleetProgress.Text = totalSteps > 0 ? $"{statusPrefix} (0/{totalSteps})..." : statusPrefix;
            return OpCts.Token;
        }

        private void AdvanceProgress(string statusPrefix)
        {
            if (IsDisposed) return;
            if (pbFleet.Visible && pbFleet.Value < pbFleet.Maximum) pbFleet.Value++;
            lblFleetProgress.Text = $"{statusPrefix} ({pbFleet.Value}/{pbFleet.Maximum})";
        }

        private void EndBusy(string? finalText = null)
        {
            OpCts?.Dispose();
            OpCts = null;
            if (IsDisposed) return;
            UseWaitCursor = false;
            btnCheckAll.Enabled = btnDeployBatch.Enabled = btnApplyMode.Enabled = btnSync.Enabled = true;
            btnCancelOp.Enabled = false;
            pbFleet.Visible = false;
            if (finalText != null) lblFleetProgress.Text = finalText;
        }

        private void LogLine(string line)
        {
            if (IsDisposed) return;
            txtLog.AppendText($"[{DateTime.Now:HH:mm:ss}] {line}\r\n");
        }

        private async Task RefreshFleetAsync()
        {
            int count = lvFleet.Items.Count;
            if (count == 0) return;
            string prefix = Utils.T("Checking hosts", "Đang kiểm tra");
            var ct = BeginBusy(count, prefix);
            using var gate = new SemaphoreSlim(4);
            var tasks = new List<Task>();

            foreach (ListViewItem li in lvFleet.Items)
            {
                if (li.Tag is not SshHostProfile prof) continue;
                var row = li;
                tasks.Add(Task.Run(async () =>
                {
                    await gate.WaitAsync();
                    try
                    {
                        if (ct.IsCancellationRequested)
                        {
                            BeginInvoke((Action)(() =>
                            {
                                if (IsDisposed) return;
                                row.SubItems[1].Text = Utils.T("Cancelled", "Đã hủy");
                                AdvanceProgress(prefix);
                            }));
                            return;
                        }
                        using var cli = new SshLinuxFwClient();
                        await cli.ConnectAsync(prof);
                        bool installed = await cli.IsAgentInstalledAsync();
                        if (!installed)
                        {
                            BeginInvoke((Action)(() =>
                            {
                                if (IsDisposed) return;
                                row.SubItems[1].Text = Utils.T("SSH OK", "SSH OK");
                                row.SubItems[2].Text = Utils.T("linuxfw not installed", "Chưa cài linuxfw");
                                row.SubItems[3].Text = "-";
                                row.SubItems[4].Text = "-";
                                row.SubItems[5].Text = "-";
                                row.BackColor = Utils.GetDisabledRowBackColor(IsDark);
                                AdvanceProgress(prefix);
                            }));
                            return;
                        }

                        var st = await cli.GetStatusAsync();
                        await cli.SampleBandwidthOnlyAsync();
                        await Task.Delay(350);
                        await cli.SampleBandwidthOnlyAsync();
                        prof.LastOsSummary = $"{st.OSPrettyName} | v{st.DaemonVersion}";
                        BeginInvoke((Action)(() =>
                        {
                            if (IsDisposed) return;
                            row.SubItems[1].Text = Utils.T("Online", "Trực tuyến");
                            row.SubItems[2].Text = $"{st.OSPrettyName} | {st.DaemonVersion}";
                            row.SubItems[3].Text = st.Mode;
                            row.SubItems[4].Text = $"{st.AppExceptionsCount} / {st.LanRulesCount} / {st.Config.DockerRules.Count} / {st.Config.IcmpPingMode}";
                            row.SubItems[5].Text = $"{Utils.FormatByteRate(cli.TotalTxBytesPerSec)} / {Utils.FormatByteRate(cli.TotalRxBytesPerSec)}";
                            row.BackColor = st.Mode == "BlockAll" ? Utils.GetBlockedRowBackColor(IsDark) : Color.Empty;
                            AdvanceProgress(prefix);
                        }));
                    }
                    catch (Exception ex)
                    {
                        BeginInvoke((Action)(() =>
                        {
                            if (IsDisposed) return;
                            row.SubItems[1].Text = Utils.T("Error", "Lỗi SSH");
                            row.SubItems[2].Text = ex.Message;
                            row.BackColor = Utils.GetBlockedRowBackColor(IsDark);
                            AdvanceProgress(prefix);
                        }));
                    }
                    finally { gate.Release(); }
                }));
            }

            await Task.WhenAll(tasks);
            AppConfigStore.Save(Config);
            if (!IsDisposed)
            {
                bool cancelled = ct.IsCancellationRequested;
                string doneMsg = cancelled
                    ? Utils.T("Status refresh cancelled.", "Đã dừng kiểm tra trạng thái.")
                    : Utils.T("Completed status refresh for all hosts.", "Đã kiểm tra xong trạng thái tất cả máy chủ.");
                LogLine(doneMsg);
                EndBusy(doneMsg);
            }
        }

        private async Task BatchInstallAsync()
        {
            var items = GetCheckedHostItems();
            if (items.Count == 0) { MessageBox.Show(this, Utils.T("Check at least one server.", "Vui lòng tích chọn ít nhất 1 máy chủ."), "LinuxFW Controller"); return; }
            string prefix = Utils.T("Deploying linuxfw", "Đang cài/cập nhật");
            var ct = BeginBusy(items.Count, prefix);
            try
            {
                foreach (var row in items)
                {
                    if (ct.IsCancellationRequested) { LogLine(Utils.T("Batch install cancelled.", "Đã dừng cài đặt hàng loạt.")); break; }
                    if (row.Tag is not SshHostProfile prof) continue;
                    LogLine($"Install/Update linuxfw -> {prof} ...");
                    try
                    {
                        using var cli = new SshLinuxFwClient();
                        await cli.ConnectAsync(prof);
                        await cli.DeployOrUpdateAgentAsync();
                        var st = await cli.GetStatusAsync();
                        if (prof.ProtectedSshPort != 22 && st.Config.ProtectedSshPort != prof.ProtectedSshPort)
                        {
                            st.Config.ProtectedSshPort = prof.ProtectedSshPort;
                            await cli.PushServerConfigAsync(st.Config, markMutation: false);
                        }
                        string defHosts = BlocklistSyncHelper.EnsureDefaultHostsCache();
                        if (!string.IsNullOrWhiteSpace(defHosts) && st.Config.Blocklists.EnableBlocklists && st.Config.Blocklists.EnableHostsBlocklist)
                        {
                            string remoteEtc = await cli.ReadRemoteFileAsync("/etc/hosts");
                            if (string.IsNullOrWhiteSpace(BlocklistSyncHelper.ExtractCustomBlockSection(remoteEtc)))
                                await cli.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, defHosts, true));
                        }
                        LogLine($"OK: {prof.Host} (v{st.DaemonVersion})");
                    }
                    catch (Exception ex) { LogLine($"FAILED {prof.Host}: {ex.Message}"); }
                    AdvanceProgress(prefix);
                }
                if (!ct.IsCancellationRequested) { EndBusy(); await RefreshFleetAsync(); }
            }
            finally { if (OpCts != null) EndBusy(); }
        }

        private async Task BatchSetModeAsync()
        {
            var items = GetCheckedHostItems();
            if (items.Count == 0) { MessageBox.Show(this, Utils.T("Check at least one server.", "Vui lòng tích chọn ít nhất 1 máy chủ."), "LinuxFW Controller"); return; }
            string mode = cmbBatchMode.SelectedItem?.ToString() ?? "Normal";
            string prefix = Utils.T($"Setting mode {mode}", $"Đổi chế độ {mode}");
            var ct = BeginBusy(items.Count, prefix);
            try
            {
                foreach (var row in items)
                {
                    if (ct.IsCancellationRequested) { LogLine(Utils.T("Batch mode update cancelled.", "Đã dừng đổi chế độ hàng loạt.")); break; }
                    if (row.Tag is not SshHostProfile prof) continue;
                    try
                    {
                        using var cli = new SshLinuxFwClient();
                        await cli.ConnectAsync(prof);
                        await cli.SetModeAsync(mode);
                        LogLine($"Mode -> {mode} OK: {prof.Host}");
                    }
                    catch (Exception ex) { LogLine($"Mode FAILED {prof.Host}: {ex.Message}"); }
                    AdvanceProgress(prefix);
                }
                if (!ct.IsCancellationRequested) { EndBusy(); await RefreshFleetAsync(); }
            }
            finally { if (OpCts != null) EndBusy(); }
        }

        private async Task BatchSyncAsync()
        {
            var items = GetCheckedHostItems();
            if (items.Count == 0) { MessageBox.Show(this, Utils.T("Check at least one target server.", "Vui lòng tích chọn ít nhất 1 máy chủ đích."), "LinuxFW Controller"); return; }
            if (cmbSource.SelectedItem is not SourceChoice srcChoice) return;

            string prefix = Utils.T("Syncing config", "Đang đồng bộ");
            var ct = BeginBusy(items.Count, prefix);
            try
            {
                LinuxFwServerConfig srcCfg;
                string srcHostsSection = BlocklistSyncHelper.EnsureDefaultHostsCache();

                if (srcChoice.UseActiveConnection && ActiveSsh.IsConnected)
                {
                    srcCfg = (await ActiveSsh.GetStatusAsync()).Config;
                    if (chkBlocklists.Checked)
                    {
                        string etc = await ActiveSsh.ReadRemoteFileAsync("/etc/hosts");
                        string sec = BlocklistSyncHelper.ExtractCustomBlockSection(etc);
                        if (!string.IsNullOrWhiteSpace(sec)) srcHostsSection = sec;
                    }
                }
                else if (srcChoice.Profile != null)
                {
                    using var srcCli = new SshLinuxFwClient();
                    await srcCli.ConnectAsync(srcChoice.Profile);
                    srcCfg = (await srcCli.GetStatusAsync()).Config;
                    if (chkBlocklists.Checked)
                    {
                        string etc = await srcCli.ReadRemoteFileAsync("/etc/hosts");
                        string sec = BlocklistSyncHelper.ExtractCustomBlockSection(etc);
                        if (!string.IsNullOrWhiteSpace(sec)) srcHostsSection = sec;
                    }
                }
                else return;

                foreach (var row in items)
                {
                    if (ct.IsCancellationRequested) { LogLine(Utils.T("Batch sync cancelled.", "Đã dừng đồng bộ hàng loạt.")); break; }
                    if (row.Tag is not SshHostProfile targetProf) continue;
                    if (srcChoice.Profile != null && string.Equals(targetProf.Id, srcChoice.Profile.Id, StringComparison.Ordinal))
                    {
                        LogLine($"SKIP (source == target): {targetProf.Host}");
                        AdvanceProgress(prefix);
                        continue;
                    }
                    LogLine($"Sync -> {targetProf} ...");
                    try
                    {
                        using var cli = new SshLinuxFwClient();
                        await cli.ConnectAsync(targetProf);
                        var dst = (await cli.GetStatusAsync()).Config;
                        FleetSyncHelper.CopySelectedSections(
                            srcCfg, dst,
                            apps: chkApps.Checked,
                            lan: chkLan.Checked,
                            docker: chkDocker.Checked,
                            blocklists: chkBlocklists.Checked,
                            schedules: chkSched.Checked,
                            security: chkSec.Checked,
                            keepTargetSshAndMode: chkKeepSshMode.Checked);
                        await cli.PushServerConfigAsync(dst, markMutation: false);

                        if (chkBlocklists.Checked)
                        {
                            bool enableHosts = dst.Blocklists.EnableBlocklists && dst.Blocklists.EnableHostsBlocklist;
                            string remoteEtc = await cli.ReadRemoteFileAsync("/etc/hosts");
                            await cli.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, srcHostsSection, enableHosts));
                        }
                        LogLine($"SYNC OK: {targetProf.Host}");
                    }
                    catch (Exception ex) { LogLine($"SYNC FAILED {targetProf.Host}: {ex.Message}"); }
                    AdvanceProgress(prefix);
                }
                if (!ct.IsCancellationRequested) { EndBusy(); await RefreshFleetAsync(); }
            }
            catch (Exception ex) { LogLine($"ERROR loading source config: {ex.Message}"); }
            finally { if (OpCts != null) EndBusy(); }
        }

        private async Task ConnectHighlightedHostAsync()
        {
            if (SelectActiveHostCallback == null || lvFleet.SelectedItems.Count != 1 || lvFleet.SelectedItems[0].Tag is not SshHostProfile prof) return;
            Close();
            await SelectActiveHostCallback(prof.Id);
        }
    }
}
