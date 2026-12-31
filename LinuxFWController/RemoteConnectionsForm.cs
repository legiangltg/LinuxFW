using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class RemoteConnectionsForm : Form
    {
        private readonly MainForm HostCtrl;
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly ListView list;
        private readonly CheckBox chkShowActive, chkShowListen, chkShowBlocked, chkShowInternet, chkShowLocal, chkShowIn, chkShowOut, chkProcessTree, chkAutoRefresh;
        private readonly NumericUpDown numBlockedSec, numRefreshSec;
        private readonly TextBox txtFilter, txtSelectedDetail;
        private readonly Label lblStatus;
        private readonly System.Windows.Forms.Timer refreshTimer;

        private List<RemoteConnectionRow> LastConnections = new();
        private List<BlockLogEntry> LastBlockedLogs = new();
        private bool MenuOpen;

        public RemoteConnectionsForm(MainForm hostCtrl, AppConfig cfg, SshLinuxFwClient ssh)
        {
            HostCtrl = hostCtrl; Config = cfg; Ssh = ssh;
            this.Text = Utils.T("LinuxFW Live Per-App Connections", "Kết nối trực tiếp theo App - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1280, 636);
            this.MinimumSize = new Size(980, 460);
            this.KeyPreview = true;

            Controls.Add(new Label { Text = Utils.T("Filter:", "Lọc:"), Location = new Point(12, 13), AutoSize = true });
            txtFilter = new TextBox { Location = new Point(54, 10), Width = 320 };
            Utils.SetPlaceholder(txtFilter, Utils.T("Filter by app, PID, IP, port, ipv4/ipv6, note...", "Lọc theo app, PID, IP, cổng, ipv4/ipv6, ghi chú..."));
            txtFilter.TextChanged += (_, _) => RenderRows();
            var btnClear = new Button { Text = Utils.T("Clear", "Xóa lọc"), Location = new Point(380, 9), Size = new Size(68, 24) };
            btnClear.Click += (_, _) => txtFilter.Clear();
            lblStatus = new Label { Location = new Point(460, 13), Size = new Size(640, 18), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };
            var btnMgr = new Button { Text = Utils.T("App Rules Manager...", "Quản lý Quy tắc App..."), Location = new Point(1110, 9), Size = new Size(158, 24), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnMgr.Click += (_, _) => HostCtrl.ShowRulesManager(0, this);

            var ctx = new ContextMenuStrip();
            ctx.Items.Add(Utils.T("Create Per-App Rule (1/2/3 ĐK)...", "Tạo quy tắc App/IP/Port (1/2/3 ĐK)..."), AppIcons.AddBitmap, (_, _) => OpenQuickBuilder());
            ctx.Items.Add(Utils.T("⬇ Allow App Inbound (IN)", "⬇ Cho phép App Chiều Vào (IN)"), AppIcons.AddBitmap, async (_, _) => await QuickAppDirectionAsync("In", "Allow"));
            ctx.Items.Add(Utils.T("⬇ Block App Inbound (IN)", "⬇ Chặn App Chiều Vào (IN)"), AppIcons.RemoveBitmap, async (_, _) => await QuickAppDirectionAsync("In", "Block"));
            ctx.Items.Add(Utils.T("⬆ Allow App Outbound (OUT)", "⬆ Cho phép App Chiều Ra (OUT)"), AppIcons.AddBitmap, async (_, _) => await QuickAppDirectionAsync("Out", "Allow"));
            ctx.Items.Add(Utils.T("⬆ Block App Outbound (OUT)", "⬆ Chặn App Chiều Ra (OUT)"), AppIcons.RemoveBitmap, async (_, _) => await QuickAppDirectionAsync("Out", "Block"));
            ctx.Items.Add(Utils.T("Hard Block App (IN && OUT)", "Chặn cứng App (Vào && Ra)"), AppIcons.RemoveBitmap, async (_, _) => await QuickAppPolicyAsync("HardBlock"));
            ctx.Items.Add(new ToolStripSeparator());
            ctx.Items.Add(Utils.T("Copy Remote IP", "Sao chép IP đích"), null, (_, _) => CopySelectedField(r => r.RemoteAddress));
            ctx.Items.Add(Utils.T("Copy Executable Path", "Sao chép Đường dẫn App"), null, (_, _) => CopySelectedField(r => r.ExePath));
            ctx.Items.Add(Utils.T("Copy Command Line", "Sao chép Dòng lệnh"), null, (_, _) => CopySelectedField(r => r.CommandLine));
            ctx.Items.Add(new ToolStripSeparator());
            ctx.Items.Add(Utils.T("Lookup IP Info...", "Tra cứu IP..."), AppIcons.InfoBitmap, async (_, _) => await LookupIpAsync());
            ctx.Items.Add(Utils.T("Edit Note...", "Sửa ghi chú..."), AppIcons.EditBitmap, (_, _) => EditNote());
            ctx.Items.Add(Utils.T("Kill Process (kill -9 PID)", "Dừng tiến trình Linux..."), AppIcons.RemoveBitmap, async (_, _) => await KillSelectedPidAsync());
            ctx.Opening += (_, e) => { MenuOpen = true; if (list.SelectedItems.Count == 0) e.Cancel = true; };
            ctx.Closed += (_, _) => MenuOpen = false;

            list = new ListView { Location = new Point(12, 42), Size = new Size(1256, 456), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true, ContextMenuStrip = ctx };
            list.Columns.Add(Utils.T("Process (PID)", "Tiến trình (PID)"), 145);
            list.Columns.Add("CPU", 58);
            list.Columns.Add("RAM", 74);
            list.Columns.Add(Utils.T("TX Rate", "Gửi/s"), 76);
            list.Columns.Add(Utils.T("RX Rate", "Nhận/s"), 76);
            list.Columns.Add(Utils.T("Executable Path", "Đường dẫn App"), 195);
            list.Columns.Add(Utils.T("Service Unit", "Dịch vụ systemd"), 115);
            list.Columns.Add(Utils.T("Proto", "Giao thức"), 86);
            list.Columns.Add(Utils.T("L.Port", "Cổng nguồn"), 64);
            list.Columns.Add(Utils.T("Local IP", "IP nguồn"), 110);
            list.Columns.Add(Utils.T("R.Port", "Cổng đích"), 64);
            list.Columns.Add(Utils.T("Remote IP", "IP đích"), 120);
            list.Columns.Add(Utils.T("Network", "Mạng"), 68);
            list.Columns.Add(Utils.T("Dir", "Chiều"), 58);
            list.Columns.Add(Utils.T("State / Reason", "Trạng thái"), 130);
            list.Columns.Add(Utils.T("User", "User"), 85);
            list.Columns.Add(Utils.T("Command Line", "Dòng lệnh"), 195);
            list.Columns.Add(Utils.T("Note", "Ghi chú"), 130);
            list.DoubleClick += (_, _) => EditNote();
            list.SelectedIndexChanged += (_, _) => UpdateSelectedDetail();
            ListViewSortHelper.Attach(list, col => col switch { 1 or 8 or 10 => SortColumnKind.Numeric, 2 or 3 or 4 => SortColumnKind.ByteSize, 9 or 11 => SortColumnKind.IpAddress, _ => SortColumnKind.Text });
            Utils.SetDoubleBuffering(list, true);

            txtSelectedDetail = new TextBox { Location = new Point(12, 504), Size = new Size(1256, 22), ReadOnly = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, Text = Utils.T("Select a row to inspect full executable path, endpoints, and command line.", "Chọn một dòng để xem nhanh đường dẫn, endpoint và dòng lệnh đầy đủ.") };

            var flpFilters = new FlowLayoutPanel
            {
                Location = new Point(12, 532),
                Size = new Size(1256, 54),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                WrapContents = true,
                Padding = new Padding(0)
            };
            CheckBox MakeFilterChk(string txt, bool chk) => new CheckBox { Text = txt, AutoSize = true, Checked = chk, Margin = new Padding(0, 4, 12, 2) };
            chkShowActive = MakeFilterChk(Utils.T("Established", "Đang kết nối"), cfg.ConnectionsShowActive);
            chkShowListen = MakeFilterChk(Utils.T("Listening", "Cổng mở"), cfg.ConnectionsShowListen);
            chkShowBlocked = MakeFilterChk(Utils.T("Blocked (sec):", "Bị chặn (s):"), cfg.ConnectionsShowBlocked);
            chkShowBlocked.Margin = new Padding(0, 4, 4, 2);
            numBlockedSec = new NumericUpDown { Width = 62, Minimum = 5, Maximum = 86400, Value = Math.Max(5, cfg.ConnectionsBlockedLookbackSeconds), Margin = new Padding(0, 1, 12, 2) };
            chkShowInternet = MakeFilterChk("Internet", cfg.ConnectionsShowInternet);
            chkShowLocal = MakeFilterChk("Local / LAN", cfg.ConnectionsShowLocal);
            chkProcessTree = MakeFilterChk(Utils.T("Process Tree", "Cây tiến trình"), cfg.ConnectionsProcessTree);
            chkShowIn = MakeFilterChk(Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"), cfg.ConnectionsShowInbound);
            chkShowOut = MakeFilterChk(Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"), cfg.ConnectionsShowOutbound);
            chkAutoRefresh = MakeFilterChk(Utils.T("Auto-refresh (s):", "Tự làm mới (s):"), false);
            chkAutoRefresh.Margin = new Padding(0, 4, 4, 2);
            numRefreshSec = new NumericUpDown { Width = 54, Minimum = 1, Maximum = 60, Value = Math.Max(1, Math.Min(60, cfg.ConnectionsRefreshSeconds)), Margin = new Padding(0, 1, 4, 2) };
            flpFilters.Controls.AddRange(new Control[] { chkShowActive, chkShowListen, chkShowBlocked, numBlockedSec, chkShowInternet, chkShowLocal, chkProcessTree, chkShowIn, chkShowOut, chkAutoRefresh, numRefreshSec });
            foreach (var c in new[] { chkShowActive, chkShowListen, chkShowBlocked, chkShowInternet, chkShowLocal, chkShowIn, chkShowOut, chkProcessTree }) c.CheckedChanged += (_, _) => RenderRows();

            int y2 = 594;
            bool dark = Utils.IsDarkModeActive(cfg);
            var pnlLeg = Utils.CreateLegendStrip(dark, (Utils.GetBlockedRowBackColor(dark), Utils.T("Red: Blocked", "Đỏ: Bị chặn")), (dark ? Color.FromArgb(30, 30, 30) : SystemColors.Window, Utils.T("No color: Allowed", "Không màu: Cho phép")), (Utils.GetMutedForeColor(dark), Utils.T("Gray text: Listening", "Chữ xám: Listening")));
            pnlLeg.Location = new Point(12, y2 + 6); pnlLeg.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;

            var btnRef = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(1062, y2), Size = new Size(98, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnRef.Click += async (_, _) => await FetchAndRenderAsync();
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(1168, y2), Size = new Size(100, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnClose.Click += (_, _) => Close();
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { txtFilter, btnClear, lblStatus, btnMgr, list, txtSelectedDetail, flpFilters, pnlLeg, btnRef, btnClose });
            this.KeyDown += async (_, e) =>
            {
                if (e.KeyCode == Keys.F5) { e.Handled = true; await FetchAndRenderAsync(); }
                else if (e.Control && e.KeyCode == Keys.F) { e.Handled = true; txtFilter.Focus(); txtFilter.SelectAll(); }
            };

            refreshTimer = new System.Windows.Forms.Timer { Interval = (int)numRefreshSec.Value * 1000 };
            refreshTimer.Tick += async (_, _) => { if (!IsDisposed && !MenuOpen && chkAutoRefresh.Checked) await FetchAndRenderAsync(); };
            chkAutoRefresh.CheckedChanged += (_, _) => refreshTimer.Enabled = chkAutoRefresh.Checked;
            numRefreshSec.ValueChanged += (_, _) => refreshTimer.Interval = (int)numRefreshSec.Value * 1000;
            this.FormClosing += (_, _) =>
            {
                refreshTimer.Stop();
                refreshTimer.Dispose();
                Config.ConnectionsShowActive = chkShowActive.Checked;
                Config.ConnectionsShowListen = chkShowListen.Checked;
                Config.ConnectionsShowBlocked = chkShowBlocked.Checked;
                Config.ConnectionsBlockedLookbackSeconds = (int)numBlockedSec.Value;
                Config.ConnectionsShowInternet = chkShowInternet.Checked;
                Config.ConnectionsShowLocal = chkShowLocal.Checked;
                Config.ConnectionsShowInbound = chkShowIn.Checked;
                Config.ConnectionsShowOutbound = chkShowOut.Checked;
                Config.ConnectionsProcessTree = chkProcessTree.Checked;
                Config.ConnectionsRefreshSeconds = (int)numRefreshSec.Value;
                AppConfigStore.Save(Config);
            };

            Utils.ApplyTheme(this, cfg, list);
            _ = FetchAndRenderAsync();
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == Keys.Escape && txtFilter.Focused && txtFilter.TextLength > 0)
            {
                txtFilter.Clear();
                return true;
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        private async Task FetchAndRenderAsync()
        {
            if (!Ssh.IsConnected) { lblStatus.Text = Utils.T("Not connected via SSH.", "Chưa kết nối SSH."); return; }
            try
            {
                var snapTask = Ssh.GetConnectionsAndInterfacesAsync();
                var logsTask = chkShowBlocked.Checked ? Ssh.GetBlockedLogsAsync(150) : Task.FromResult(new List<BlockLogEntry>());
                await Task.WhenAll(snapTask, logsTask);
                if (IsDisposed) return;
                LastConnections = snapTask.Result.Connections; LastBlockedLogs = logsTask.Result;
                RenderRows();
            }
            catch (Exception ex) { if (!IsDisposed) lblStatus.Text = ex.Message; }
        }

        private void RenderRows()
        {
            var merged = new List<RemoteConnectionRow>();
            foreach (var r in LastConnections)
            {
                bool isListen = string.Equals(r.State, "LISTEN", StringComparison.OrdinalIgnoreCase) || string.Equals(r.State, "UNCONN", StringComparison.OrdinalIgnoreCase);
                if (isListen && !chkShowListen.Checked) continue;
                if (!isListen && !chkShowActive.Checked) continue;
                bool isIn = isListen || string.Equals(r.Direction, "In", StringComparison.OrdinalIgnoreCase);
                if (isIn && !chkShowIn.Checked) continue;
                if (!isIn && !chkShowOut.Checked) continue;
                if (!isListen && r.Network == RemoteNetworkKind.Internet && !chkShowInternet.Checked) continue;
                if (!isListen && (r.Network == RemoteNetworkKind.Local || r.Network == RemoteNetworkKind.Loopback) && !chkShowLocal.Checked) continue;
                merged.Add(r);
            }
            if (chkShowBlocked.Checked)
            {
                DateTime cutoff = DateTime.UtcNow.AddSeconds(-(double)numBlockedSec.Value);
                foreach (var b in LastBlockedLogs)
                {
                    if (b.TimestampUtc < cutoff) continue;
                    bool bIn = string.Equals(b.Direction, "In", StringComparison.OrdinalIgnoreCase);
                    if (bIn && !chkShowIn.Checked) continue;
                    if (!bIn && !chkShowOut.Checked) continue;
                    var net = Utils.ClassifyIp(b.RemoteIP);
                    if (net == RemoteNetworkKind.Internet && !chkShowInternet.Checked) continue;
                    if ((net == RemoteNetworkKind.Local || net == RemoteNetworkKind.Loopback) && !chkShowLocal.Checked) continue;
                    var pm = (b.PID > 0 && Ssh.LastProcessMetrics != null && Ssh.LastProcessMetrics.TryGetValue(b.PID, out var foundPm)) ? foundPm : null;
                    merged.Add(new RemoteConnectionRow
                    {
                        Pid = b.PID, ParentPid = b.PPID, ProcessName = b.ProcessName, ExePath = b.ExePath, ServiceUnit = b.ServiceUnit,
                        Protocol = b.Protocol, LocalPort = b.LocalPort, LocalAddress = b.LocalIP, RemotePort = b.RemotePort, RemoteAddress = b.RemoteIP,
                        Network = net, Direction = b.Direction, State = $"BLOCKED ({b.Reason})", Timestamp = b.TimestampUtc.ToLocalTime(),
                        UserName = b.UserName, CommandLine = b.CommandLine, IsBlockedLog = true, BlockedReason = b.Reason,
                        CpuPercent = pm?.CpuPercent ?? 0, MemoryBytes = pm?.MemoryBytes ?? 0, HasResourceStats = pm?.HasResourceStats ?? false
                    });
                }
            }
            string hostId = Config.GetActiveHost()?.Id ?? "default";
            string q = txtFilter.Text.Trim();
            if (q.Length > 0) merged = merged.Where(r =>
            {
                Config.ConnectionNotes.TryGetValue($"{hostId}|{r.ExePath}|{r.RemoteAddress}", out string? note);
                return r.ProcessName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || r.ExePath.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || r.ServiceUnit.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || r.UserName.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || r.CommandLine.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || r.State.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || r.RemoteAddress.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0
                    || r.RemotePort.ToString().Contains(q)
                    || r.LocalPort.ToString().Contains(q)
                    || ((Utils.IsIPv6Address(r.LocalAddress) || Utils.IsIPv6Address(r.RemoteAddress)) ? "ipv6" : "ipv4").Contains(q.ToLowerInvariant())
                    || (!string.IsNullOrEmpty(note) && note!.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
            }).ToList();
            if (chkProcessTree.Checked) merged.Sort((a, b) => { int c = a.ParentPid.CompareTo(b.ParentPid); return c != 0 ? c : a.Pid.CompareTo(b.Pid); });

            bool dark = Utils.IsDarkModeActive(Config);
            list.BeginUpdate(); list.Items.Clear();
            foreach (var r in merged)
            {
                string title = r.Pid > 0 ? (chkProcessTree.Checked && r.ParentPid > 1 ? $"  └─ {r.ProcessName} ({r.Pid})" : $"{r.ProcessName} ({r.Pid})") : r.ProcessName;
                Config.ConnectionNotes.TryGetValue($"{hostId}|{r.ExePath}|{r.RemoteAddress}", out string? note);
                string cpuTxt = (r.Pid > 0 && r.HasResourceStats)
                    ? string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0:0.0}%", r.CpuPercent)
                    : "-";
                string ramTxt = (r.Pid > 0 && r.HasResourceStats)
                    ? Utils.FormatByteCount(r.MemoryBytes)
                    : "-";
                string protoLabel = $"{r.Protocol} ({((Utils.IsIPv6Address(r.LocalAddress) || Utils.IsIPv6Address(r.RemoteAddress)) ? "IPv6" : "IPv4")})";
                string dirLabel = string.Equals(r.Direction, "In", StringComparison.OrdinalIgnoreCase) ? "⬇ IN" : "⬆ OUT";
                var li = new ListViewItem(new[]
                {
                    title, cpuTxt, ramTxt, Utils.FormatByteRate(r.SendBps), Utils.FormatByteRate(r.RecvBps), r.ExePath, r.ServiceUnit, protoLabel, r.LocalPort.ToString(), r.LocalAddress, r.RemotePort.ToString(), r.RemoteAddress,
                    Utils.FormatNetworkKind(r.Network), dirLabel, r.State, r.UserName, r.CommandLine, note ?? ""
                }) { Tag = r };
                if (r.IsBlockedLog) li.BackColor = Utils.GetBlockedRowBackColor(dark);
                else if (string.Equals(r.State, "LISTEN", StringComparison.OrdinalIgnoreCase) || string.Equals(r.State, "UNCONN", StringComparison.OrdinalIgnoreCase)) li.ForeColor = Utils.GetMutedForeColor(dark);
                list.Items.Add(li);
            }
            list.EndUpdate();
            string hostRes = Ssh.HostMemTotalBytes > 0
                ? string.Format(System.Globalization.CultureInfo.InvariantCulture, " | CPU {0:0.0}% | RAM {1} / {2} ({3:0}%)",
                    Ssh.HostCpuPercent, Utils.FormatByteCount(Ssh.HostMemUsedBytes), Utils.FormatByteCount(Ssh.HostMemTotalBytes),
                    100.0 * Ssh.HostMemUsedBytes / Ssh.HostMemTotalBytes)
                : string.Empty;
            int inCnt = merged.Count(x => string.Equals(x.Direction, "In", StringComparison.OrdinalIgnoreCase));
            int outCnt = merged.Count - inCnt;
            lblStatus.Text = Utils.T(
                $"{merged.Count} row(s) [⬇IN:{inCnt} | ⬆OUT:{outCnt}]{hostRes} | Up {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} / Down {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}",
                $"{merged.Count} dòng [⬇Vào:{inCnt} | ⬆Ra:{outCnt}]{hostRes} | Gửi {Utils.FormatByteRate(Ssh.TotalTxBytesPerSec)} / Nhận {Utils.FormatByteRate(Ssh.TotalRxBytesPerSec)}");
        }

        private async Task QuickAppDirectionAsync(string direction, string action)
        {
            if (list.SelectedItems.Count == 0) return;
            var st = await Ssh.GetStatusAsync();
            foreach (ListViewItem li in list.SelectedItems)
            {
                if (li.Tag is RemoteConnectionRow r && !string.IsNullOrEmpty(r.ExePath))
                {
                    var ex = st.Config.AppExceptions.FirstOrDefault(x => string.Equals(x.Target, r.ExePath, StringComparison.OrdinalIgnoreCase) && x.PolicyKind == "RuleList");
                    if (ex == null) { ex = new AppException { SubjectKind = "Executable", Target = r.ExePath, PolicyKind = "RuleList", Rules = new List<GranularRule>(), Comment = $"From Connections ({r.ProcessName})" }; st.Config.AppExceptions.Add(ex); }
                    ex.Rules ??= new List<GranularRule>();
                    ex.Rules.RemoveAll(gr => string.Equals(gr.Direction, direction, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(gr.RemoteAddresses) && string.IsNullOrEmpty(gr.LocalPorts) && string.IsNullOrEmpty(gr.RemotePorts));
                    ex.Rules.Insert(0, new GranularRule { Action = action, Direction = direction, Protocol = "tcpudp", Name = $"{action} {direction}" });
                }
            }
            await Ssh.PushServerConfigAsync(st.Config);
            await FetchAndRenderAsync();
        }

        private void OpenQuickBuilder()
        {
            if (list.SelectedItems.Count != 1 || list.SelectedItems[0].Tag is not RemoteConnectionRow r) return;
            var entry = new BlockLogEntry { PID = r.Pid, PPID = r.ParentPid, ProcessName = r.ProcessName, ExePath = r.ExePath, ServiceUnit = r.ServiceUnit, UserName = r.UserName, CommandLine = r.CommandLine, Direction = r.Direction, Protocol = r.Protocol, LocalIP = r.LocalAddress, LocalPort = r.LocalPort, RemoteIP = r.RemoteAddress, RemotePort = r.RemotePort, Network = Utils.FormatNetworkKind(r.Network) };
            _ = HostCtrl.PromptQuickRuleAsync(entry, this);
        }

        private async Task QuickAppPolicyAsync(string policy)
        {
            if (list.SelectedItems.Count == 0) return;
            var st = await Ssh.GetStatusAsync();
            foreach (ListViewItem li in list.SelectedItems)
            {
                if (li.Tag is RemoteConnectionRow r && !string.IsNullOrEmpty(r.ExePath))
                {
                    st.Config.AppExceptions.RemoveAll(x => string.Equals(x.Target, r.ExePath, StringComparison.OrdinalIgnoreCase));
                    st.Config.AppExceptions.Add(new AppException { SubjectKind = "Executable", Target = r.ExePath, PolicyKind = policy, Comment = $"From Connections ({r.ProcessName})" });
                }
            }
            await Ssh.PushServerConfigAsync(st.Config);
            await FetchAndRenderAsync();
        }

        private async Task LookupIpAsync()
        {
            if (list.SelectedItems.Count == 1 && list.SelectedItems[0].Tag is RemoteConnectionRow r && IPAddress.TryParse(r.RemoteAddress, out var ip))
            {
                string info = await IpInfoLookupHelper.LookupFormattedIpInfoAsync(ip);
                if (!IsDisposed && !Disposing) MessageBox.Show(this, info, $"IP Info - {ip}");
            }
        }

        private void EditNote()
        {
            if (list.SelectedItems.Count != 1 || list.SelectedItems[0].Tag is not RemoteConnectionRow r) return;
            string hostId = Config.GetActiveHost()?.Id ?? "default";
            string k = $"{hostId}|{r.ExePath}|{r.RemoteAddress}";
            Config.ConnectionNotes.TryGetValue(k, out string? cur);
            using var f = new Form { Text = Utils.T("Connection Note", "Ghi chú kết nối"), Icon = AppIcons.ShieldBlue, FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(380, 120), MaximizeBox = false, MinimizeBox = false };
            var tb = new TextBox { Text = cur ?? "", Location = new Point(12, 16), Width = 354 };
            var ok = new Button { Text = Utils.T("Save", "Lưu"), DialogResult = DialogResult.OK, Location = new Point(200, 70), Size = new Size(78, 28) };
            var ca = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(288, 70), Size = new Size(78, 28) };
            f.AcceptButton = ok; f.CancelButton = ca; f.Controls.AddRange(new Control[] { tb, ok, ca });
            Utils.ApplyTheme(f, Config);
            if (f.ShowDialog(this) == DialogResult.OK) { if (string.IsNullOrWhiteSpace(tb.Text)) Config.ConnectionNotes.Remove(k); else Config.ConnectionNotes[k] = tb.Text.Trim(); AppConfigStore.Save(Config); RenderRows(); }
        }

        private void UpdateSelectedDetail()
        {
            if (list.SelectedItems.Count != 1 || list.SelectedItems[0].Tag is not RemoteConnectionRow r)
            {
                txtSelectedDetail.Text = Utils.T("Select a row to inspect full executable path, endpoints, and command line.", "Chọn một dòng để xem nhanh đường dẫn, endpoint và dòng lệnh đầy đủ.");
                return;
            }
            string app = string.IsNullOrEmpty(r.ExePath) ? r.ProcessName : r.ExePath;
            txtSelectedDetail.Text = $"[{r.State}] {app} | {r.LocalAddress}:{r.LocalPort} -> {r.RemoteAddress}:{r.RemotePort} | Cmd: {(string.IsNullOrEmpty(r.CommandLine) ? "-" : r.CommandLine)}";
        }

        private void CopySelectedField(Func<RemoteConnectionRow, string> selector)
        {
            if (list.SelectedItems.Count != 1 || list.SelectedItems[0].Tag is not RemoteConnectionRow r) return;
            string val = selector(r) ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(val)) Clipboard.SetText(val);
        }

        private async Task KillSelectedPidAsync()
        {
            if (list.SelectedItems.Count != 1 || list.SelectedItems[0].Tag is not RemoteConnectionRow r || r.Pid <= 1) return;
            if (MessageBox.Show(this, $"kill -9 {r.Pid} ({r.ProcessName})?", "LinuxFW", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            await Ssh.RunCommandAsync($"kill -9 {r.Pid}", asRoot: true);
            await FetchAndRenderAsync();
        }
    }
}
