using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class RemoteHistoryForm : Form
    {
        private const int DayPageSize = 2000;
        private readonly MainForm HostCtrl;
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly ComboBox cmbDay, cmbRetention;
        private readonly Button btnNewer, btnOlder, btnPrev, btnNext, btnPull, btnPrune, btnDel, btnClear, btnRef;
        private readonly Label lblPage, lblTotal, lblStatus;
        private readonly ListView list;
        private readonly CheckBox chkIn, chkOut, chkNet, chkLocal;
        private readonly TextBox txtSearch;
        private readonly bool IsDark;

        private HistoryDayInfo[] Days = Array.Empty<HistoryDayInfo>();
        private List<BlockLogEntry> PageEntries = new();
        private List<BlockLogEntry> Filtered = new();
        private int TotalAll, DayTotal, PageIdx, SortCol;
        private bool SortAsc, SuppressUi;

        public RemoteHistoryForm(MainForm hostCtrl, AppConfig cfg, SshLinuxFwClient ssh)
        {
            HostCtrl = hostCtrl; Config = cfg; Ssh = ssh; IsDark = Utils.IsDarkModeActive(cfg);
            this.Text = Utils.T("LinuxFW Blocked History (Per-App Logs)", "Lịch sử chặn theo App - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1120, 540);
            this.MinimumSize = new Size(920, 440);
            this.KeyPreview = true;

            Controls.Add(new Label { Text = Utils.T("Date:", "Ngày:"), Location = new Point(12, 14), AutoSize = true });
            cmbDay = new ComboBox { Location = new Point(56, 10), Width = 175, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDay.SelectedIndexChanged += (_, _) => { if (!SuppressUi) { PageIdx = 0; _ = LoadPageAsync(); } };
            btnNewer = new Button { Text = "<", Location = new Point(236, 10), Size = new Size(28, 24) };
            btnNewer.Click += (_, _) => { if (cmbDay.SelectedIndex > 0) cmbDay.SelectedIndex--; };
            btnOlder = new Button { Text = ">", Location = new Point(268, 10), Size = new Size(28, 24) };
            btnOlder.Click += (_, _) => { if (cmbDay.SelectedIndex < cmbDay.Items.Count - 1) cmbDay.SelectedIndex++; };
            btnPrev = new Button { Text = "<<", Location = new Point(308, 10), Size = new Size(34, 24) };
            btnPrev.Click += (_, _) => { if (PageIdx > 0) { PageIdx--; _ = LoadPageAsync(); } };
            lblPage = new Label { Location = new Point(346, 14), Size = new Size(78, 18), TextAlign = ContentAlignment.MiddleCenter };
            btnNext = new Button { Text = ">>", Location = new Point(428, 10), Size = new Size(34, 24) };
            btnNext.Click += (_, _) => { if ((PageIdx + 1) * DayPageSize < DayTotal) { PageIdx++; _ = LoadPageAsync(); } };
            btnPull = new Button { Text = Utils.T("Pull Linux Logs", "Kéo log Linux"), Location = new Point(476, 10), Size = new Size(125, 24) };
            btnPull.Click += async (_, _) => await PullAsync();
            lblTotal = new Label { Location = new Point(612, 14), Size = new Size(495, 18), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, TextAlign = ContentAlignment.MiddleRight };

            var ctx = new ContextMenuStrip();
            ctx.Items.Add(Utils.T("Create Per-App Rule (1/2/3 ĐK)...", "Tạo quy tắc chi tiết cho App..."), AppIcons.AddBitmap, (_, _) => { if (list.SelectedIndices.Count == 1) _ = HostCtrl.PromptQuickRuleAsync(Filtered[list.SelectedIndices[0]], this); });
            ctx.Items.Add(Utils.T("⬇ Allow App Inbound (IN)", "⬇ Mở App Chiều Vào (IN)"), AppIcons.AddBitmap, async (_, _) => await QuickHistoryAppDirectionAsync("In", "Allow"));
            ctx.Items.Add(Utils.T("⬆ Allow App Outbound (OUT)", "⬆ Mở App Chiều Ra (OUT)"), AppIcons.AddBitmap, async (_, _) => await QuickHistoryAppDirectionAsync("Out", "Allow"));
            ctx.Items.Add(new ToolStripSeparator());
            ctx.Items.Add(Utils.T("Copy Remote IP", "Sao chép IP đích/nguồn"), null, (_, _) => { if (list.SelectedIndices.Count == 1 && !string.IsNullOrEmpty(Filtered[list.SelectedIndices[0]].RemoteIP)) Clipboard.SetText(Filtered[list.SelectedIndices[0]].RemoteIP); });
            ctx.Items.Add(Utils.T("Copy Executable Path", "Sao chép Đường dẫn App"), null, (_, _) => { if (list.SelectedIndices.Count == 1 && !string.IsNullOrEmpty(Filtered[list.SelectedIndices[0]].ExePath)) Clipboard.SetText(Filtered[list.SelectedIndices[0]].ExePath); });

            list = new ListView { Location = new Point(12, 42), Size = new Size(1096, 404), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, View = View.Details, VirtualMode = true, FullRowSelect = true, GridLines = true, ContextMenuStrip = ctx };
            list.Columns.Add(Utils.T("Timestamp", "Thời gian"), 140);
            list.Columns.Add(Utils.T("Process / App", "Ứng dụng"), 185);
            list.Columns.Add(Utils.T("PID", "PID"), 55);
            list.Columns.Add(Utils.T("Dir", "Chiều"), 55);
            list.Columns.Add(Utils.T("Proto", "Giao thức"), 60);
            list.Columns.Add(Utils.T("Local Port", "Port nguồn"), 72);
            list.Columns.Add(Utils.T("Remote IP:Port", "Đích (Remote)"), 165);
            list.Columns.Add(Utils.T("Network", "Mạng"), 70);
            list.Columns.Add(Utils.T("Reason", "Lý do chặn"), 230);
            list.RetrieveVirtualItem += (_, e) =>
            {
                if (e.ItemIndex < 0 || e.ItemIndex >= Filtered.Count) { e.Item = new ListViewItem(new string[9]); return; }
                var x = Filtered[e.ItemIndex];
                string dirLabel = string.Equals(x.Direction, "In", StringComparison.OrdinalIgnoreCase) ? "⬇ IN" : "⬆ OUT";
                var li = new ListViewItem(new[] { x.TimestampUtc.ToLocalTime().ToString("yyyy/MM/dd HH:mm:ss"), x.DisplayApp, x.PID.ToString(), dirLabel, x.Protocol, x.LocalPort.ToString(), $"{x.RemoteIP}:{x.RemotePort}", x.Network, x.Reason });
                if (string.Equals(x.EventType, "BLOCK", StringComparison.OrdinalIgnoreCase)) li.BackColor = Utils.GetBlockedRowBackColor(IsDark);
                e.Item = li;
            };
            list.ColumnClick += (_, e) => { SortAsc = (SortCol == e.Column) ? !SortAsc : false; SortCol = e.Column; ApplyFilter(); };
            Utils.SetDoubleBuffering(list, true);

            chkIn = new CheckBox { Text = Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"), Location = new Point(12, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Checked = true };
            chkOut = new CheckBox { Text = Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"), Location = new Point(126, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Checked = true };
            chkNet = new CheckBox { Text = "Internet", Location = new Point(250, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Checked = true };
            chkLocal = new CheckBox { Text = "Local", Location = new Point(328, 456), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Checked = true };
            foreach (var c in new[] { chkIn, chkOut, chkNet, chkLocal }) c.CheckedChanged += (_, _) => ApplyFilter();

            Controls.Add(new Label { Text = Utils.T("Search:", "Tìm:"), Location = new Point(402, 458), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Left });
            txtSearch = new TextBox { Location = new Point(450, 454), Width = 240, Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            txtSearch.TextChanged += (_, _) => ApplyFilter();
            Utils.SetPlaceholder(txtSearch, Utils.T("Filter app, IP, port, reason... (Ctrl+F)", "Lọc App, IP, cổng, lý do... (Ctrl+F)"));
            var btnClearSearch = new Button { Text = "×", Location = new Point(694, 453), Size = new Size(26, 24), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnClearSearch.Click += (_, _) => { txtSearch.Clear(); txtSearch.Focus(); };
            Controls.Add(btnClearSearch);
            Controls.Add(new Label { Text = Utils.T("Keep days:", "Giữ:"), Location = new Point(735, 458), AutoSize = true, Anchor = AnchorStyles.Bottom | AnchorStyles.Right });
            cmbRetention = new ComboBox { Location = new Point(795, 454), Width = 150, DropDownStyle = ComboBoxStyle.DropDownList, Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            cmbRetention.Items.AddRange(new object[] { 0, 7, 30, 90, 180, 365 }); cmbRetention.SelectedItem = cfg.HistoryRetentionDays;
            if (cmbRetention.SelectedIndex < 0) cmbRetention.SelectedIndex = 2;
            cmbRetention.SelectedIndexChanged += (_, _) => { if (cmbRetention.SelectedItem is int d) { Config.HistoryRetentionDays = d; AppConfigStore.Save(Config); } };
            btnPrune = new Button { Text = Utils.T("Prune now", "Dọn cũ"), Location = new Point(952, 453), Size = new Size(156, 24), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnPrune.Click += (_, _) =>
            {
                if (cmbRetention.SelectedItem is int d && d > 0)
                {
                    if (MessageBox.Show(this, Utils.T($"Delete history logs older than {d} days?", $"Xóa các log lịch sử cũ hơn {d} ngày?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                    RemoteHistoryStore.PruneOlderThanDays(HostId, d);
                    _ = LoadDaysAsync();
                }
            };

            lblStatus = new Label { Location = new Point(12, 496), Size = new Size(340, 20), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, AutoEllipsis = true };
            var pnlLeg = Utils.CreateLegendStrip(IsDark, (Utils.GetBlockedRowBackColor(IsDark), Utils.T("Red: Blocked", "Đỏ: Bị chặn")), (IsDark ? Color.FromArgb(30, 30, 30) : SystemColors.Window, Utils.T("No color: Allowed", "Không màu: Cho phép")));
            pnlLeg.Location = new Point(358, 496); pnlLeg.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;

            var btnCsv = new Button { Text = Utils.T("Export CSV", "Xuất CSV"), Location = new Point(590, 492), Size = new Size(96, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnCsv.Click += (_, _) => ExportCsv();
            btnDel = new Button { Text = Utils.T("Delete selected", "Xóa đã chọn"), Location = new Point(694, 492), Size = new Size(122, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right, Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnDel.Click += (_, _) => DeleteSelected();
            btnClear = new Button { Text = Utils.T("Clear all", "Xóa hết"), Location = new Point(824, 492), Size = new Size(90, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnClear.Click += (_, _) =>
            {
                if (TotalAll > 0 && MessageBox.Show(this, Utils.T("Delete ALL saved blocked history for this server?", "Xóa TOÀN BỘ lịch sử chặn đã lưu của máy chủ này?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                RemoteHistoryStore.ClearAll(HostId);
                _ = LoadDaysAsync();
            };
            btnRef = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(922, 492), Size = new Size(90, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnRef.Click += (_, _) => _ = LoadDaysAsync();
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(1020, 492), Size = new Size(88, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnClose.Click += (_, _) => Close();
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { cmbDay, btnNewer, btnOlder, btnPrev, lblPage, btnNext, btnPull, lblTotal, list, chkIn, chkOut, chkNet, chkLocal, txtSearch, cmbRetention, btnPrune, lblStatus, pnlLeg, btnCsv, btnDel, btnClear, btnRef, btnClose });
            this.KeyDown += async (_, e) =>
            {
                if (e.KeyCode == Keys.F5) { e.Handled = true; if (Ssh.IsConnected && Ssh.IsAgentInstalled) await PullAsync(); else await LoadDaysAsync(); }
                else if (e.Control && e.KeyCode == Keys.F) { e.Handled = true; txtSearch.Focus(); txtSearch.SelectAll(); }
                else if (e.KeyCode == Keys.Delete && list.Focused && list.SelectedIndices.Count > 0) { e.Handled = true; DeleteSelected(); }
            };
            Utils.ApplyTheme(this, cfg, list);
            _ = LoadDaysAsync();
        }

        private string HostId => Config.GetActiveHost()?.Id ?? "default";

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == Keys.Escape && txtSearch.Focused && txtSearch.TextLength > 0)
            {
                txtSearch.Clear();
                return true;
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        private void SetBusy(bool busy)
        {
            if (IsDisposed) return;
            UseWaitCursor = busy;
            btnPull.Enabled = !busy;
            btnRef.Enabled = !busy;
            btnDel.Enabled = !busy;
            btnClear.Enabled = !busy;
            btnPrune.Enabled = !busy;
        }

        private async Task PullAsync()
        {
            if (!Ssh.IsConnected)
            {
                MessageBox.Show(this, Utils.T("Connect via SSH first to pull logs.", "Vui lòng kết nối SSH trước để kéo log."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!Ssh.IsAgentInstalled)
            {
                MessageBox.Show(this, Utils.T("Per-app block logs require linuxfw daemon on the Linux host.", "Log chặn theo App yêu cầu cài đặt dịch vụ linuxfw trên máy chủ Linux."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            SetBusy(true);
            lblStatus.Text = Utils.T("Pulling logs from Linux...", "Đang kéo log từ Linux...");
            try
            {
                var logs = await Ssh.GetBlockedLogsAsync(500);
                RemoteHistoryStore.AppendUnique(HostId, logs);
                await LoadDaysAsync();
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); }
        }

        private async Task LoadDaysAsync()
        {
            var res = await Task.Run(() => (days: RemoteHistoryStore.GetAvailableDays(HostId, out int t), tot: t));
            if (IsDisposed) return;
            Days = res.days; TotalAll = res.tot; SuppressUi = true; cmbDay.Items.Clear();
            foreach (var d in Days) cmbDay.Items.Add($"{d.Date} ({d.Count:N0})");
            if (cmbDay.Items.Count > 0) cmbDay.SelectedIndex = 0;
            SuppressUi = false; PageIdx = 0;
            await LoadPageAsync();
        }

        private async Task LoadPageAsync()
        {
            if (Days.Length == 0 || cmbDay.SelectedIndex < 0) { PageEntries.Clear(); DayTotal = 0; ApplyFilter(); return; }
            string day = Days[cmbDay.SelectedIndex].Date;
            var res = await Task.Run(() => (arr: RemoteHistoryStore.ReadDayPage(HostId, day, PageIdx * DayPageSize, DayPageSize, out int dt), dt));
            if (IsDisposed) return;
            DayTotal = res.dt; PageEntries = new List<BlockLogEntry>(res.arr); ApplyFilter();
        }

        private void ApplyFilter()
        {
            string q = txtSearch.Text.Trim();
            Filtered = PageEntries.Where(e =>
                (!string.Equals(e.Direction, "In", StringComparison.OrdinalIgnoreCase) || chkIn.Checked)
                && (!string.Equals(e.Direction, "Out", StringComparison.OrdinalIgnoreCase) || chkOut.Checked)
                && (e.Network != "Internet" || chkNet.Checked)
                && ((e.Network != "Local" && e.Network != "Loopback") || chkLocal.Checked)
                && (q.Length == 0 || e.DisplayApp.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 || e.RemoteIP.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 || e.Reason.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 || e.RemotePort.ToString().Contains(q) || e.LocalPort.ToString().Contains(q))).ToList();

            Filtered.Sort((a, b) =>
            {
                int cmp = SortCol switch
                {
                    1 => string.Compare(a.DisplayApp, b.DisplayApp, StringComparison.OrdinalIgnoreCase),
                    2 => a.PID.CompareTo(b.PID),
                    3 => string.Compare(a.Direction, b.Direction, StringComparison.OrdinalIgnoreCase),
                    4 => string.Compare(a.Protocol, b.Protocol, StringComparison.OrdinalIgnoreCase),
                    5 => a.LocalPort.CompareTo(b.LocalPort),
                    6 => string.Compare($"{a.RemoteIP}:{a.RemotePort}", $"{b.RemoteIP}:{b.RemotePort}", StringComparison.OrdinalIgnoreCase),
                    7 => string.Compare(a.Network, b.Network, StringComparison.OrdinalIgnoreCase),
                    8 => string.Compare(a.Reason, b.Reason, StringComparison.OrdinalIgnoreCase),
                    _ => a.TimestampUtc.CompareTo(b.TimestampUtc)
                };
                return SortAsc ? cmp : -cmp;
            });

            list.BeginUpdate(); list.SelectedIndices.Clear(); list.VirtualListSize = Filtered.Count; list.EndUpdate();
            int pages = Math.Max(1, (DayTotal + DayPageSize - 1) / DayPageSize);
            lblPage.Text = $"{PageIdx + 1} / {pages}";
            lblTotal.Text = Utils.T(
                $"Days: {Days.Length} | Total: {TotalAll:N0} | File: {Utils.FormatByteCount(RemoteHistoryStore.GetFileSizeBytes(HostId))}",
                $"Số ngày: {Days.Length} | Tổng log: {TotalAll:N0} | Dung lượng: {Utils.FormatByteCount(RemoteHistoryStore.GetFileSizeBytes(HostId))}");
            if (Days.Length == 0)
            {
                lblStatus.Text = Ssh.IsConnected && !Ssh.IsAgentInstalled
                    ? Utils.T("Native mode (no linuxfw per-app logs)", "Chế độ Native (cần linuxfw để có log theo App)")
                    : Utils.T("Empty — click 'Pull Linux Logs' to fetch", "Chưa có log — bấm 'Kéo log Linux' để tải");
            }
            else
            {
                int inCnt = Filtered.Count(x => string.Equals(x.Direction, "In", StringComparison.OrdinalIgnoreCase));
                int outCnt = Filtered.Count - inCnt;
                lblStatus.Text = Utils.T(
                    $"Day: {DayTotal:N0} | Show: {Filtered.Count:N0} [⬇IN:{inCnt} | ⬆OUT:{outCnt}]",
                    $"Trong ngày: {DayTotal:N0} | Hiện: {Filtered.Count:N0} [⬇Vào:{inCnt} | ⬆Ra:{outCnt}]");
            }
        }

        private void DeleteSelected()
        {
            if (list.SelectedIndices.Count == 0) return;
            if (MessageBox.Show(this, Utils.T($"Delete {list.SelectedIndices.Count} selected log entry(ies)?", $"Xóa {list.SelectedIndices.Count} dòng log đã chọn?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            var ids = new HashSet<string>();
            foreach (int i in list.SelectedIndices) if (i >= 0 && i < Filtered.Count) ids.Add(Filtered[i].Id);
            RemoteHistoryStore.DeleteByIds(HostId, ids);
            _ = LoadDaysAsync();
        }

        private async Task QuickHistoryAppDirectionAsync(string direction, string action)
        {
            if (!Ssh.IsConnected || !Ssh.IsAgentInstalled || list.SelectedIndices.Count != 1) return;
            var entry = Filtered[list.SelectedIndices[0]];
            string target = !string.IsNullOrEmpty(entry.ExePath) ? entry.ExePath : entry.ServiceUnit;
            if (string.IsNullOrEmpty(target)) return;
            string kind = !string.IsNullOrEmpty(entry.ExePath) ? "Executable" : "Service";
            SetBusy(true);
            try
            {
                var st = await Ssh.GetStatusAsync();
                var ex = st.Config.AppExceptions.FirstOrDefault(x => string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase) && x.PolicyKind == "RuleList");
                if (ex == null) { ex = new AppException { SubjectKind = kind, Target = target, PolicyKind = "RuleList", Rules = new List<GranularRule>(), Comment = $"From History ({entry.ProcessName})" }; st.Config.AppExceptions.Add(ex); }
                ex.Rules ??= new List<GranularRule>();
                ex.Rules.RemoveAll(gr => string.Equals(gr.Direction, direction, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(gr.RemoteAddresses) && string.IsNullOrEmpty(gr.LocalPorts) && string.IsNullOrEmpty(gr.RemotePorts));
                ex.Rules.Insert(0, new GranularRule { Action = action, Direction = direction, Protocol = "tcpudp", Name = $"{action} {direction}" });
                await Ssh.PushServerConfigAsync(st.Config);
                if (!IsDisposed) MessageBox.Show(this, Utils.T($"Applied {action} ({direction}) for {target}.", $"Đã áp dụng {action} ({direction}) cho {target}."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); }
        }

        private void ExportCsv()
        {
            using var sfd = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = $"linuxfw-history-{DateTime.Now:yyyyMMdd}.csv" };
            if (sfd.ShowDialog(this) != DialogResult.OK) return;
            var sb = new StringBuilder();
            sb.AppendLine("Timestamp,App,PID,Dir,Proto,LocalPort,RemoteIP,RemotePort,Network,Reason");
            foreach (var x in Filtered) sb.AppendLine($"\"{x.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\",\"{x.DisplayApp}\",{x.PID},{x.Direction},{x.Protocol},{x.LocalPort},{x.RemoteIP},{x.RemotePort},{x.Network},\"{x.Reason}\"");
            File.WriteAllText(sfd.FileName, sb.ToString(), Encoding.UTF8);
        }
    }
}
