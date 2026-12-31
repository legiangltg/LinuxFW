using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class RemoteStatisticsForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly ComboBox cmbRange;
        private readonly Button btnRef;
        private readonly Label lblSummary;
        private readonly ListView lvApps, lvIps, lvPorts, lvDaily, lvIfaceBw;
        private bool Loading;

        public RemoteStatisticsForm(AppConfig cfg, SshLinuxFwClient ssh)
        {
            Config = cfg; Ssh = ssh;
            this.Text = Utils.T("LinuxFW Traffic & Per-App Statistics", "Thống kê chặn App & Lưu lượng LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(940, 560);
            this.MinimumSize = new Size(760, 440);
            this.KeyPreview = true;
            this.KeyDown += (_, e) => { if (e.KeyCode == Keys.F5) { e.Handled = true; _ = LoadAsync(); } };

            Controls.Add(new Label { Text = Utils.T("Range:", "Khoảng:"), Location = new Point(12, 14), AutoSize = true });
            cmbRange = new ComboBox { Location = new Point(90, 10), Width = 160, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbRange.Items.AddRange(new object[]
            {
                Utils.T("All Time", "Toàn bộ thời gian"),
                Utils.T("Last 24 Hours", "24 giờ qua"),
                Utils.T("Last 7 Days", "7 ngày qua"),
                Utils.T("Last 30 Days", "30 ngày qua")
            });
            cmbRange.SelectedIndex = 0;
            cmbRange.SelectedIndexChanged += (_, _) => _ = LoadAsync();
            lblSummary = new Label { Location = new Point(260, 14), Size = new Size(665, 20), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };

            var tabs = new TabControl { Location = new Point(12, 42), Size = new Size(916, 466), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            lvApps = MakeLv(c => (c >= 1 && c <= 3) ? SortColumnKind.Numeric : SortColumnKind.Text);
            lvApps.Columns.AddRange(new[]
            {
                new ColumnHeader { Text = Utils.T("Application / Binary", "Ứng dụng / Binary"), Width = 310 },
                new ColumnHeader { Text = Utils.T("⬇ IN", "⬇ Vào"), Width = 80 },
                new ColumnHeader { Text = Utils.T("⬆ OUT", "⬆ Ra"), Width = 80 },
                new ColumnHeader { Text = Utils.T("Total", "Tổng"), Width = 85 },
                new ColumnHeader { Text = Utils.T("Last Reason", "Lý do gần nhất"), Width = 280 }
            });
            var ctxApps = new ContextMenuStrip();
            ctxApps.Items.Add(Utils.T("Copy App Path", "Sao chép đường dẫn App"), null, (_, _) => { if (lvApps.SelectedItems.Count == 1) Clipboard.SetText(lvApps.SelectedItems[0].Text); });
            lvApps.ContextMenuStrip = ctxApps;

            lvIps = MakeLv(c => c == 0 ? SortColumnKind.IpAddress : SortColumnKind.Numeric);
            lvIps.Columns.AddRange(new[]
            {
                new ColumnHeader { Text = Utils.T("Remote IP", "IP đích / nguồn"), Width = 200 },
                new ColumnHeader { Text = Utils.T("Network", "Mạng"), Width = 110 },
                new ColumnHeader { Text = Utils.T("Blocked", "Số lần chặn"), Width = 120 },
                new ColumnHeader { Text = Utils.T("Last Seen", "Lần cuối"), Width = 190 }
            });
            var ctxIps = new ContextMenuStrip();
            ctxIps.Items.Add(Utils.T("Copy IP Address", "Sao chép địa chỉ IP"), null, (_, _) => { if (lvIps.SelectedItems.Count == 1) Clipboard.SetText(lvIps.SelectedItems[0].Text); });
            ctxIps.Items.Add(Utils.T("Lookup IP Info...", "Tra cứu IP..."), AppIcons.InfoBitmap, async (_, _) =>
            {
                if (lvIps.SelectedItems.Count == 1 && System.Net.IPAddress.TryParse(lvIps.SelectedItems[0].Text, out var ip))
                {
                    string info = await IpInfoLookupHelper.LookupFormattedIpInfoAsync(ip);
                    if (!IsDisposed) MessageBox.Show(this, info, $"IP Info - {ip}");
                }
            });
            lvIps.ContextMenuStrip = ctxIps;

            lvPorts = MakeLv(c => c <= 1 ? SortColumnKind.Numeric : SortColumnKind.Text);
            lvPorts.Columns.AddRange(new[]
            {
                new ColumnHeader { Text = Utils.T("Port", "Cổng"), Width = 120 },
                new ColumnHeader { Text = Utils.T("Blocked", "Số lần chặn"), Width = 120 },
                new ColumnHeader { Text = Utils.T("Proto", "Giao thức"), Width = 110 },
                new ColumnHeader { Text = Utils.T("Direction", "Chiều"), Width = 130 }
            });

            lvDaily = MakeLv(c => c == 0 ? SortColumnKind.DateTime : SortColumnKind.Numeric);
            lvDaily.Columns.AddRange(new[]
            {
                new ColumnHeader { Text = Utils.T("Date", "Ngày"), Width = 160 },
                new ColumnHeader { Text = Utils.T("⬇ Inbound", "⬇ Chiều Vào"), Width = 135 },
                new ColumnHeader { Text = Utils.T("⬆ Outbound", "⬆ Chiều Ra"), Width = 135 },
                new ColumnHeader { Text = Utils.T("Total", "Tổng"), Width = 130 }
            });

            lvIfaceBw = MakeLv(c => c >= 2 ? SortColumnKind.ByteSize : SortColumnKind.Text);
            lvIfaceBw.Columns.AddRange(new[]
            {
                new ColumnHeader { Text = Utils.T("Interface", "Card mạng"), Width = 130 },
                new ColumnHeader { Text = Utils.T("State / IP", "Trạng thái / IP"), Width = 270 },
                new ColumnHeader { Text = Utils.T("TX Rate", "Tốc độ gửi"), Width = 110 },
                new ColumnHeader { Text = Utils.T("RX Rate", "Tốc độ nhận"), Width = 110 },
                new ColumnHeader { Text = Utils.T("Total TX", "Tổng gửi"), Width = 120 },
                new ColumnHeader { Text = Utils.T("Total RX", "Tổng nhận"), Width = 120 }
            });

            void Add(string t, ListView lv) { var tp = new TabPage(t); tp.Controls.Add(lv); tabs.TabPages.Add(tp); }
            Add(Utils.T("Top Blocked Apps", "Top App bị chặn"), lvApps);
            Add(Utils.T("Top Blocked IPs", "Top IP bị chặn"), lvIps);
            Add(Utils.T("Top Attacked Ports", "Top Cổng"), lvPorts);
            Add(Utils.T("Daily Activity", "Theo ngày"), lvDaily);
            Add(Utils.T("Interface Bandwidth", "Băng thông card"), lvIfaceBw);

            btnRef = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(734, 518), Size = new Size(92, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnRef.Click += (_, _) => _ = LoadAsync();
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(836, 518), Size = new Size(92, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnClose.Click += (_, _) => Close();
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { cmbRange, lblSummary, tabs, btnRef, btnClose });
            Utils.ApplyTheme(this, cfg, lvApps, lvIps, lvPorts, lvDaily, lvIfaceBw);
            _ = LoadAsync();
        }

        private static ListView MakeLv(Func<int, SortColumnKind> k)
        {
            var lv = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
            Utils.SetDoubleBuffering(lv, true); ListViewSortHelper.Attach(lv, k); return lv;
        }

        private async Task LoadAsync()
        {
            if (Loading || IsDisposed) return;
            Loading = true;
            UseWaitCursor = true;
            btnRef.Enabled = false;
            cmbRange.Enabled = false;
            lblSummary.Text = Utils.T("Loading statistics...", "Đang tải thống kê...");
            try
            {
                string hostId = Config.GetActiveHost()?.Id ?? "default";
                DateTime cutoff = cmbRange.SelectedIndex switch { 1 => DateTime.UtcNow.AddHours(-24), 2 => DateTime.UtcNow.AddDays(-7), 3 => DateTime.UtcNow.AddDays(-30), _ => DateTime.MinValue };
                var entries = await Task.Run(() =>
                {
                    var all = new List<BlockLogEntry>();
                    foreach (var d in RemoteHistoryStore.GetAvailableDays(hostId, out _))
                    {
                        int off = 0;
                        while (true)
                        {
                            var page = RemoteHistoryStore.ReadDayPage(hostId, d.Date, off, 4000, out int dt);
                            if (page.Length == 0) break;
                            all.AddRange(page); off += page.Length; if (off >= dt) break;
                        }
                    }
                    return cutoff == DateTime.MinValue ? all : all.Where(x => x.TimestampUtc >= cutoff).ToList();
                });
                if (IsDisposed) return;

                var appAgg = new Dictionary<string, (int inC, int outC, string reason)>(StringComparer.OrdinalIgnoreCase);
                var ipAgg = new Dictionary<string, (string net, int cnt, DateTime last)>(StringComparer.OrdinalIgnoreCase);
                var portAgg = new Dictionary<string, (int p, string proto, string dir, int cnt)>();
                var dayAgg = new Dictionary<DateTime, (int inC, int outC)>();

                foreach (var e in entries)
                {
                    string app = string.IsNullOrEmpty(e.DisplayApp) ? "unknown" : e.DisplayApp;
                    appAgg.TryGetValue(app, out var a);
                    if (string.Equals(e.Direction, "In", StringComparison.OrdinalIgnoreCase)) a.inC++; else a.outC++;
                    a.reason = e.Reason; appAgg[app] = a;
                    if (!string.IsNullOrEmpty(e.RemoteIP)) { ipAgg.TryGetValue(e.RemoteIP, out var i); i.cnt++; if (e.TimestampUtc > i.last) i.last = e.TimestampUtc; i.net = e.Network; ipAgg[e.RemoteIP] = i; }
                    int pt = e.TargetRulePort;
                    if (pt > 0) { string pk = $"{pt}|{e.Protocol}|{e.Direction}"; portAgg.TryGetValue(pk, out var po); po.p = pt; po.proto = e.Protocol; po.dir = e.Direction; po.cnt++; portAgg[pk] = po; }
                    var d = e.TimestampUtc.ToLocalTime().Date; dayAgg.TryGetValue(d, out var da); if (e.Direction == "In") da.inC++; else da.outC++; dayAgg[d] = da;
                }

                lvApps.BeginUpdate(); lvApps.Items.Clear(); foreach (var kv in appAgg.OrderByDescending(x => x.Value.inC + x.Value.outC).Take(200)) lvApps.Items.Add(new ListViewItem(new[] { kv.Key, kv.Value.inC.ToString(), kv.Value.outC.ToString(), (kv.Value.inC + kv.Value.outC).ToString(), kv.Value.reason })); lvApps.EndUpdate();
                lvIps.BeginUpdate(); lvIps.Items.Clear(); foreach (var kv in ipAgg.OrderByDescending(x => x.Value.cnt).Take(200)) lvIps.Items.Add(new ListViewItem(new[] { kv.Key, kv.Value.net, kv.Value.cnt.ToString(), kv.Value.last.ToLocalTime().ToString("yyyy-MM-dd HH:mm") })); lvIps.EndUpdate();
                lvPorts.BeginUpdate(); lvPorts.Items.Clear(); foreach (var kv in portAgg.Values.OrderByDescending(x => x.cnt).Take(200)) lvPorts.Items.Add(new ListViewItem(new[] { kv.p.ToString(), kv.cnt.ToString(), kv.proto, string.Equals(kv.dir, "In", StringComparison.OrdinalIgnoreCase) ? "⬇ IN" : "⬆ OUT" })); lvPorts.EndUpdate();
                lvDaily.BeginUpdate(); lvDaily.Items.Clear(); foreach (var kv in dayAgg.OrderByDescending(x => x.Key)) lvDaily.Items.Add(new ListViewItem(new[] { kv.Key.ToString("yyyy-MM-dd"), kv.Value.inC.ToString(), kv.Value.outC.ToString(), (kv.Value.inC + kv.Value.outC).ToString() })); lvDaily.EndUpdate();
                lblSummary.Text = entries.Count == 0
                    ? Utils.T("No local block logs yet — open Blocked History and click 'Pull Linux Logs'.", "Chưa có log chặn — hãy mở 'Lịch sử chặn' và bấm 'Kéo log Linux' để thu thập.")
                    : Utils.T($"Total Events: {entries.Count:N0} | Unique Apps: {appAgg.Count} | Unique IPs: {ipAgg.Count}", $"Tổng sự kiện: {entries.Count:N0} | Số App: {appAgg.Count} | Số IP: {ipAgg.Count}");

                if (Ssh.IsConnected)
                {
                    try
                    {
                        var snap = await Ssh.GetConnectionsAndInterfacesAsync();
                        if (!IsDisposed) { lvIfaceBw.BeginUpdate(); lvIfaceBw.Items.Clear(); foreach (var inf in snap.Interfaces) lvIfaceBw.Items.Add(new ListViewItem(new[] { inf.Name, $"{inf.State} {inf.Addresses}", Utils.FormatByteRate(inf.TxBps), Utils.FormatByteRate(inf.RxBps), Utils.FormatByteCount(inf.TxBytes), Utils.FormatByteCount(inf.RxBytes) })); lvIfaceBw.EndUpdate(); }
                    }
                    catch { }
                }
            }
            catch (Exception ex) { if (!IsDisposed) lblSummary.Text = ex.Message; }
            finally
            {
                Loading = false;
                if (!IsDisposed) { UseWaitCursor = false; btnRef.Enabled = true; cmbRange.Enabled = true; }
            }
        }
    }
}
