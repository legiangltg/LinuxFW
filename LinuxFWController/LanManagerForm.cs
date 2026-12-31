using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class LanManagerForm : Form
    {
        private readonly MainForm HostCtrl;
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly bool IsDark;

        private readonly Label lblSummary, lblNote;
        private readonly Button btnToggleAutoLan, btnLanOnlyMode, btnRefresh, btnApplySpecials;
        private readonly TabControl tabs;
        private readonly ListView lvSubnets, lvDevices, lvLanRules;
        private readonly TextBox txtDeviceSearch;
        private readonly Dictionary<string, CheckBox> SpecialChecks = new(StringComparer.OrdinalIgnoreCase);
        private readonly CheckBox chkLanPingOnly;

        private HostStatusSnapshot CurrentStatus = new();
        private List<LanSubnetInfo> DetectedSubnets = new();
        private List<LanNeighborDevice> Devices = new();
        private bool ClosingStarted;

        private bool IsClosingOrDisposed => ClosingStarted || IsDisposed || Disposing;

        public LanManagerForm(MainForm hostCtrl, AppConfig cfg, SshLinuxFwClient ssh)
        {
            HostCtrl = hostCtrl;
            Config = cfg;
            Ssh = ssh;
            IsDark = Utils.IsDarkModeActive(cfg);

            this.Text = Utils.T("LAN Network Manager - LinuxFW", "Quản lý Mạng LAN - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1060, 650);
            this.MinimumSize = new Size(920, 540);
            this.KeyPreview = true;
            this.FormClosing += (_, _) => ClosingStarted = true;
            this.KeyDown += async (_, e) =>
            {
                if (e.KeyCode == Keys.F5) { e.Handled = true; await ReloadAsync(); }
                else if (e.Control && e.KeyCode == Keys.F) { e.Handled = true; tabs.SelectedIndex = 1; txtDeviceSearch.Focus(); txtDeviceSearch.SelectAll(); }
            };

            lblSummary = new Label
            {
                Location = new Point(12, 12),
                Size = new Size(560, 22),
                Font = new Font(this.Font, FontStyle.Bold),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };

            btnToggleAutoLan = new Button { Text = Utils.T("Toggle LAN Auto-Allow", "Bật/Tắt Tự mở LAN"), Location = new Point(578, 8), Size = new Size(195, 28), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnToggleAutoLan.Click += AsyncAct(ToggleAutoAllowLanAsync);

            btnLanOnlyMode = new Button { Text = Utils.T("LAN Only Mode", "Chế độ Chỉ LAN"), Location = new Point(779, 8), Size = new Size(165, 28), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            btnLanOnlyMode.Click += AsyncAct(ToggleLanOnlyModeAsync);

            btnRefresh = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(950, 8), Size = new Size(98, 28), Anchor = AnchorStyles.Top | AnchorStyles.Right, Image = AppIcons.RefreshBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnRefresh.Click += AsyncAct(ReloadAsync);

            tabs = new TabControl { Location = new Point(12, 42), Size = new Size(1036, 558), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };

            // Tab 1: Subnets & Special LAN Exceptions
            var tpOverview = new TabPage(Utils.T("Subnets && Special LAN Exceptions", "Dải mạng LAN && Ngoại lệ đặc biệt"));
            var lblSubHdr = new Label
            {
                Text = Utils.T("Detected Local Network Subnets on Server Interfaces (allow a specific subnet instead of opening all private ranges):",
                               "Các dải mạng LAN phát hiện trên card mạng máy chủ (nên mở đích danh subnet thay vì mở toàn bộ dải private):"),
                Location = new Point(8, 8),
                Size = new Size(1010, 18),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                AutoEllipsis = true
            };

            lvSubnets = MakeLv(c => c == 2 ? SortColumnKind.IpAddress : SortColumnKind.Text);
            lvSubnets.Location = new Point(8, 28);
            lvSubnets.Size = new Size(1012, 165);
            lvSubnets.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            lvSubnets.Columns.Add(Utils.T("Interface", "Card mạng"), 120);
            lvSubnets.Columns.Add(Utils.T("Host IP / Prefix", "IP trên Card"), 190);
            lvSubnets.Columns.Add(Utils.T("LAN Network CIDR", "Dải mạng Subnet"), 200);
            lvSubnets.Columns.Add(Utils.T("Family", "Giao thức IP"), 90);
            lvSubnets.Columns.Add(Utils.T("Current Firewall Policy", "Trạng thái Rule LAN hiện tại"), 370);

            var flpSubBtns = new FlowLayoutPanel { Location = new Point(8, 198), Size = new Size(1012, 34), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, WrapContents = false };
            flpSubBtns.Controls.AddRange(new Control[]
            {
                MakeBtn(Utils.T("⇅ Allow Subnet (IN && OUT)", "⇅ Mở Subnet này (Vào && Ra)"), AppIcons.AddBitmap, AsyncAct(() => ApplySelectedSubnetAsync(true, true))),
                MakeBtn(Utils.T("⬇ Allow Subnet (IN only)", "⬇ Chỉ mở Subnet Vào (IN)"), AppIcons.AddBitmap, AsyncAct(() => ApplySelectedSubnetAsync(true, false))),
                MakeBtn(Utils.T("⬆ Allow Subnet (OUT only)", "⬆ Chỉ mở Subnet Ra (OUT)"), AppIcons.AddBitmap, AsyncAct(() => ApplySelectedSubnetAsync(false, true))),
                MakeBtn(Utils.T("Block / Clear Subnet Rule", "Xóa rule Subnet"), AppIcons.RemoveBitmap, AsyncAct(() => ApplySelectedSubnetAsync(false, false)))
            });

            var grpSpecial = new GroupBox
            {
                Text = Utils.T("Special LAN Exceptions (Scoped to LocalSubnet / LAN Only — Never Open to Internet)",
                               "Ngoại lệ LAN đặc biệt (Chỉ áp dụng trong mạng LAN nội bộ — KHÔNG mở ra Internet)"),
                Location = new Point(8, 238),
                Size = new Size(1012, 286),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };

            int sy = 22;
            foreach (var p in LanNetworkHelper.SpecialPresets)
            {
                var chk = new CheckBox
                {
                    Text = Utils.T(p.TitleEn, p.TitleVi),
                    Location = new Point(14, sy),
                    AutoSize = true
                };
                SpecialChecks[p.RuleId] = chk;
                grpSpecial.Controls.Add(chk);
                sy += 26;
            }
            chkLanPingOnly = new CheckBox
            {
                Text = Utils.T("Allow ICMP Ping inside LAN only (Block Ping from Internet — BlockInternet)",
                               "Chỉ cho phép Ping (ICMP) trong mạng LAN (Chặn Ping từ Internet — BlockInternet)"),
                Location = new Point(14, sy),
                AutoSize = true
            };
            grpSpecial.Controls.Add(chkLanPingOnly);
            sy += 30;

            lblNote = new Label
            {
                Text = Utils.T("Note: Enabling SMB (139/445) or UPnP (1900) removes those ports from the kernel Port Blocklist so LAN traffic can pass while Internet remains blocked in Normal mode.",
                               "Lưu ý: Khi bật SMB (139/445) hoặc UPnP (1900), các cổng đó được gỡ khỏi Blocklist cổng cứng để dùng trong LAN; lưu lượng từ Internet vẫn bị chặn mặc định ở chế độ Normal."),
                Location = new Point(14, sy),
                Size = new Size(760, 34),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right
            };
            btnApplySpecials = new Button
            {
                Text = Utils.T("Apply LAN Exceptions", "Áp dụng Ngoại lệ LAN"),
                Location = new Point(808, sy),
                Size = new Size(192, 34),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Right,
                Image = AppIcons.AddBitmap,
                TextImageRelation = TextImageRelation.ImageBeforeText
            };
            btnApplySpecials.Click += AsyncAct(ApplySpecialsAsync);
            grpSpecial.Controls.AddRange(new Control[] { lblNote, btnApplySpecials });

            tpOverview.Controls.AddRange(new Control[] { lblSubHdr, lvSubnets, flpSubBtns, grpSpecial });

            // Tab 2: LAN Devices & ARP/NDP Neighbors
            var tpDevices = new TabPage(Utils.T("LAN Devices && Active Hosts", "Thiết bị && IP trong LAN"));
            var pnlDevTop = new Panel { Dock = DockStyle.Top, Height = 36 };
            pnlDevTop.Controls.Add(new Label { Text = Utils.T("Filter LAN IP / MAC / Port / App:", "Lọc IP / MAC / Cổng / App:"), Location = new Point(8, 10), AutoSize = true });
            txtDeviceSearch = new TextBox { Location = new Point(215, 6), Width = 340 };
            Utils.SetPlaceholder(txtDeviceSearch, Utils.T("e.g. 172.16.10.143, zabbix, 10050, REACHABLE...", "vd: 172.16.10.143, zabbix, 10050, REACHABLE..."));
            txtDeviceSearch.TextChanged += (_, _) => RenderDevices();
            var btnClearDev = new Button { Text = "×", Location = new Point(560, 5), Size = new Size(28, 24) };
            btnClearDev.Click += (_, _) => { txtDeviceSearch.Clear(); txtDeviceSearch.Focus(); };
            pnlDevTop.Controls.AddRange(new Control[] { txtDeviceSearch, btnClearDev });

            lvDevices = MakeLv(c => c == 0 ? SortColumnKind.IpAddress : SortColumnKind.Text);
            lvDevices.Dock = DockStyle.Fill;
            lvDevices.Columns.Add(Utils.T("LAN Device IP", "IP Thiết bị LAN"), 160);
            lvDevices.Columns.Add(Utils.T("Interface", "Card mạng"), 95);
            lvDevices.Columns.Add(Utils.T("MAC Address", "Địa chỉ MAC"), 145);
            lvDevices.Columns.Add(Utils.T("Neighbor State", "Trạng thái ARP"), 105);
            lvDevices.Columns.Add(Utils.T("Dir", "Chiều"), 80);
            lvDevices.Columns.Add(Utils.T("Ports Observed", "Cổng đang dùng"), 150);
            lvDevices.Columns.Add(Utils.T("Apps", "Ứng dụng"), 130);
            lvDevices.Columns.Add(Utils.T("Rule Status", "Quy tắc hiện tại"), 145);

            var ctxDev = new ContextMenuStrip();
            ctxDev.Items.Add(Utils.T("⬇ Allow IP Inbound (IN)", "⬇ Mở IP Vào (IN)"), AppIcons.AddBitmap, AsyncAct(() => QuickDeviceRuleAsync("Allow", "Default")));
            ctxDev.Items.Add(Utils.T("⬆ Allow IP Outbound (OUT)", "⬆ Mở IP Ra (OUT)"), AppIcons.AddBitmap, AsyncAct(() => QuickDeviceRuleAsync("Default", "Allow")));
            ctxDev.Items.Add(Utils.T("⇅ Allow IP (IN && OUT)", "⇅ Mở IP (Vào && Ra)"), AppIcons.AddBitmap, AsyncAct(() => QuickDeviceRuleAsync("Allow", "Allow")));
            ctxDev.Items.Add(Utils.T("Allow Specific Port on this IP...", "Chỉ mở cổng cụ thể cho IP này..."), AppIcons.EditBitmap, AsyncAct(OpenDeviceRuleEditorAsync));
            ctxDev.Items.Add(new ToolStripSeparator());
            ctxDev.Items.Add(Utils.T("Block IP (IN && OUT)", "Chặn IP này (Vào && Ra)"), AppIcons.RemoveBitmap, AsyncAct(() => QuickDeviceRuleAsync("Block", "Block")));
            ctxDev.Items.Add(Utils.T("Clear Rules for this IP", "Xóa rule của IP này"), null, AsyncAct(ClearSelectedDeviceRulesAsync));
            lvDevices.ContextMenuStrip = ctxDev;
            lvDevices.DoubleClick += AsyncAct(OpenDeviceRuleEditorAsync);

            var flpDevBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(4), WrapContents = true };
            flpDevBar.Controls.AddRange(new Control[]
            {
                MakeBtn(Utils.T("⬇ Allow IP (IN)", "⬇ Mở IP Vào (IN)"), AppIcons.AddBitmap, AsyncAct(() => QuickDeviceRuleAsync("Allow", "Default"))),
                MakeBtn(Utils.T("⬆ Allow IP (OUT)", "⬆ Mở IP Ra (OUT)"), AppIcons.AddBitmap, AsyncAct(() => QuickDeviceRuleAsync("Default", "Allow"))),
                MakeBtn(Utils.T("⇅ Allow Both", "⇅ Mở 2 chiều"), AppIcons.AddBitmap, AsyncAct(() => QuickDeviceRuleAsync("Allow", "Allow"))),
                MakeBtn(Utils.T("Port Rule for IP...", "Mở theo Cổng cho IP..."), AppIcons.EditBitmap, AsyncAct(OpenDeviceRuleEditorAsync)),
                MakeBtn(Utils.T("Block IP", "Chặn IP"), AppIcons.RemoveBitmap, AsyncAct(() => QuickDeviceRuleAsync("Block", "Block"))),
                MakeBtn(Utils.T("Clear IP Rule", "Xóa rule IP"), null, AsyncAct(ClearSelectedDeviceRulesAsync))
            });
            tpDevices.Controls.AddRange(new Control[] { lvDevices, pnlDevTop, flpDevBar });

            // Tab 3: All LAN / IP Rules
            var tpRules = new TabPage(Utils.T("All LAN && IP Rules", "Tất cả Quy tắc IP / LAN"));
            lvLanRules = MakeLv(c => c == 0 ? SortColumnKind.IpAddress : SortColumnKind.Text);
            lvLanRules.Dock = DockStyle.Fill;
            lvLanRules.Columns.Add(Utils.T("IP / Subnet", "IP / Dải mạng"), 210);
            lvLanRules.Columns.Add(Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"), 160);
            lvLanRules.Columns.Add(Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"), 160);
            lvLanRules.Columns.Add(Utils.T("Protocol", "Giao thức"), 90);
            lvLanRules.Columns.Add(Utils.T("Note", "Ghi chú"), 370);
            lvLanRules.DoubleClick += AsyncAct(EditSelectedLanRuleAsync);

            var flpRuleBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(4), WrapContents = true };
            flpRuleBar.Controls.AddRange(new Control[]
            {
                MakeBtn(Utils.T("Add LAN / IP Rule...", "Thêm quy tắc LAN / IP..."), AppIcons.AddBitmap, AsyncAct(AddLanRuleAsync)),
                MakeBtn(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(EditSelectedLanRuleAsync)),
                MakeBtn(Utils.T("On / Off", "Bật / Tắt"), null, AsyncAct(ToggleSelectedLanRuleAsync)),
                MakeBtn(Utils.T("Delete Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, AsyncAct(DeleteSelectedLanRulesAsync))
            });
            tpRules.Controls.AddRange(new Control[] { lvLanRules, flpRuleBar });

            tabs.TabPages.AddRange(new[] { tpOverview, tpDevices, tpRules });

            var pnlLeg = Utils.CreateLegendStrip(
                IsDark,
                (Utils.GetBlockedRowBackColor(IsDark), Utils.T("Red: Blocked", "Đỏ: Đang chặn")),
                (IsDark ? Color.FromArgb(30, 30, 30) : SystemColors.Window, Utils.T("Normal: Allowed / Active", "Trắng/Mặc định: Cho phép")),
                (Utils.GetDisabledRowBackColor(IsDark), Utils.T("Gray: Disabled", "Xám: Tắt")));
            pnlLeg.Location = new Point(12, 614);
            pnlLeg.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;

            var btnFullMgr = new Button { Text = Utils.T("Full Rules Manager...", "Mở Quản lý tổng hợp..."), Location = new Point(756, 608), Size = new Size(185, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnFullMgr.Click += (_, _) => HostCtrl.ShowRulesManager(2, this);
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(948, 608), Size = new Size(100, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnClose.Click += (_, _) => Close();
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { lblSummary, btnToggleAutoLan, btnLanOnlyMode, btnRefresh, tabs, pnlLeg, btnFullMgr, btnClose });
            Utils.ApplyTheme(this, cfg, lvSubnets, lvDevices, lvLanRules);
            _ = ReloadAsync();
        }

        private static ListView MakeLv(Func<int, SortColumnKind> k)
        {
            var lv = new ListView { View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            Utils.SetDoubleBuffering(lv, true);
            ListViewSortHelper.Attach(lv, k);
            return lv;
        }

        private static Button MakeBtn(string text, Image? img, EventHandler act)
        {
            var b = new Button { Text = text, Height = 30, AutoSize = true, MinimumSize = new Size(100, 30), UseVisualStyleBackColor = true };
            if (img != null) { b.Image = img; b.TextImageRelation = TextImageRelation.ImageBeforeText; }
            b.Click += act;
            return b;
        }

        private EventHandler AsyncAct(Func<Task> act) => async (_, _) =>
        {
            if (IsClosingOrDisposed) return;
            try { await act(); }
            catch (ObjectDisposedException) { }
            catch (Exception ex) { if (!IsClosingOrDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        };

        private async Task ReloadAsync()
        {
            if (IsClosingOrDisposed || !Ssh.IsConnected) return;
            lblSummary.Text = Utils.T("Loading LAN interfaces, ARP neighbors, and firewall rules...", "Đang quét card mạng, thiết bị ARP/LAN và quy tắc...");

            var stTask = Ssh.GetStatusAsync();
            var connTask = Ssh.GetConnectionsAndInterfacesAsync();
            var neighTask = Ssh.RunCommandAsync("ip neigh show 2>/dev/null || true", asRoot: true, timeoutSec: 10);
            await Task.WhenAll(stTask, connTask, neighTask);
            if (IsClosingOrDisposed) return;

            CurrentStatus = stTask.Result;
            DetectedSubnets = LanNetworkHelper.ExtractSubnets(connTask.Result.Interfaces);
            Devices = LanNetworkHelper.ParseIpNeighborsAndMerge(neighTask.Result.StdOut, connTask.Result.Connections);
            RenderAll();
        }

        private void RenderAll()
        {
            if (IsClosingOrDisposed) return;
            var cfg = CurrentStatus.Config;
            bool hasAgent = Ssh.IsAgentInstalled;

            if (!hasAgent)
            {
                lblSummary.Text = Utils.T($"Native Firewall ({CurrentStatus.NativeFirewall}) — {DetectedSubnets.Count} subnet(s), {Devices.Count} LAN host(s)",
                                          $"Tường lửa gốc ({CurrentStatus.NativeFirewall}) — {DetectedSubnets.Count} dải LAN, {Devices.Count} thiết bị LAN");
                btnToggleAutoLan.Enabled = false;
                btnLanOnlyMode.Enabled = false;
                btnApplySpecials.Enabled = false;
            }
            else
            {
                string lanState = cfg.AllowLocalSubnet ? Utils.T("LAN Auto-Allow: ON", "Tự mở toàn bộ LAN: BẬT") : Utils.T("LAN Auto-Allow: BLOCKED (Strict)", "Tự mở toàn bộ LAN: ĐANG CHẶN (Strict)");
                lblSummary.Text = $"Mode: {cfg.Mode} | {lanState} | {DetectedSubnets.Count} subnet(s) | {Devices.Count} LAN device(s)";
                btnToggleAutoLan.Enabled = true;
                btnToggleAutoLan.Text = cfg.AllowLocalSubnet ? Utils.T("Disable LAN Auto-Allow", "Tắt Tự mở toàn bộ LAN") : Utils.T("Enable LAN Auto-Allow", "Bật Tự mở toàn bộ LAN");
                btnLanOnlyMode.Enabled = true;
                btnLanOnlyMode.Text = string.Equals(cfg.Mode, "LanOnly", StringComparison.OrdinalIgnoreCase)
                    ? Utils.T("Back to Normal Mode", "Về chế độ Normal")
                    : Utils.T("Switch to LAN Only", "Chỉ dùng LAN (Chặn Net)");
                btnApplySpecials.Enabled = true;
            }

            foreach (var kv in SpecialChecks)
                kv.Value.Checked = LanNetworkHelper.IsSpecialPresetEnabled(cfg, kv.Key);
            chkLanPingOnly.Checked = string.Equals(cfg.IcmpPingMode, "BlockInternet", StringComparison.OrdinalIgnoreCase);

            RenderSubnets();
            RenderDevices();
            RenderLanRules();
        }

        private void RenderSubnets()
        {
            var cfg = CurrentStatus.Config;
            Color redBg = Utils.GetBlockedRowBackColor(IsDark);
            lvSubnets.BeginUpdate();
            lvSubnets.Items.Clear();
            foreach (var s in DetectedSubnets)
            {
                var matching = cfg.LanRules.FirstOrDefault(r => r.Enabled && string.Equals(r.Address?.Trim(), s.NetworkCidr, StringComparison.OrdinalIgnoreCase));
                string pol;
                Color bg = Color.Empty;
                if (matching != null)
                {
                    pol = $"Rule: IN={matching.InboundAction} | OUT={matching.OutboundAction}";
                    if (string.Equals(matching.InboundAction, "Block", StringComparison.OrdinalIgnoreCase) && string.Equals(matching.OutboundAction, "Block", StringComparison.OrdinalIgnoreCase))
                        bg = redBg;
                }
                else if (cfg.AllowLocalSubnet)
                {
                    pol = Utils.T("Allowed (via AllowLocalSubnet = ON)", "Đang mở (do AllowLocalSubnet = BẬT)");
                }
                else
                {
                    pol = Utils.T("Blocked by Default (Strict)", "Chặn mặc định (Strict)");
                    bg = redBg;
                }
                var li = new ListViewItem(new[] { $"{s.InterfaceName} ({s.InterfaceState})", s.HostIpCidr, s.NetworkCidr, s.IsIPv6 ? "IPv6" : "IPv4", pol }) { Tag = s };
                if (bg != Color.Empty) li.BackColor = bg;
                lvSubnets.Items.Add(li);
            }
            lvSubnets.EndUpdate();
        }

        private void RenderDevices()
        {
            string q = txtDeviceSearch.Text.Trim();
            var cfg = CurrentStatus.Config;
            Color redBg = Utils.GetBlockedRowBackColor(IsDark);
            lvDevices.BeginUpdate();
            lvDevices.Items.Clear();
            foreach (var d in Devices)
            {
                if (q.Length > 0
                    && d.IpAddress.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && d.MacAddress.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && d.ActivePortsSummary.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && d.ActiveAppsSummary.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && d.NeighborState.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;

                var rule = cfg.LanRules.FirstOrDefault(r => r.Enabled && string.Equals(r.Address?.Trim(), d.IpAddress, StringComparison.OrdinalIgnoreCase));
                string status = rule != null
                    ? $"Rule: IN={rule.InboundAction}, OUT={rule.OutboundAction}"
                    : (cfg.AllowLocalSubnet ? Utils.T("Allowed (LAN Open)", "Mở (LAN Auto-Allow)") : Utils.T("Default Deny (No IP rule)", "Chặn mặc định (chưa có rule)"));
                var li = new ListViewItem(new[]
                {
                    d.IpAddress,
                    string.IsNullOrEmpty(d.InterfaceName) ? "-" : d.InterfaceName,
                    string.IsNullOrEmpty(d.MacAddress) ? "-" : d.MacAddress,
                    string.IsNullOrEmpty(d.NeighborState) ? "-" : d.NeighborState,
                    string.IsNullOrEmpty(d.DirectionsSummary) ? "-" : d.DirectionsSummary,
                    string.IsNullOrEmpty(d.ActivePortsSummary) ? "-" : d.ActivePortsSummary,
                    string.IsNullOrEmpty(d.ActiveAppsSummary) ? "-" : d.ActiveAppsSummary,
                    status
                }) { Tag = d };
                if (rule != null && (string.Equals(rule.InboundAction, "Block", StringComparison.OrdinalIgnoreCase) || string.Equals(rule.OutboundAction, "Block", StringComparison.OrdinalIgnoreCase)))
                    li.BackColor = redBg;
                lvDevices.Items.Add(li);
            }
            lvDevices.EndUpdate();
        }

        private void RenderLanRules()
        {
            var cfg = CurrentStatus.Config;
            Color redBg = Utils.GetBlockedRowBackColor(IsDark);
            Color grayBg = Utils.GetDisabledRowBackColor(IsDark);
            lvLanRules.BeginUpdate();
            lvLanRules.Items.Clear();
            foreach (var r in cfg.LanRules)
            {
                string inCol = $"{r.InboundAction}{(string.IsNullOrEmpty(r.InboundPorts) ? "" : $" :{r.InboundPorts}")}";
                string outCol = $"{r.OutboundAction}{(string.IsNullOrEmpty(r.OutboundPorts) ? "" : $" :{r.OutboundPorts}")}";
                var li = new ListViewItem(new[] { r.Address, inCol, outCol, r.Protocol, $"{(r.Enabled ? "" : "[Disabled] ")}{r.Note}".Trim() }) { Tag = r };
                if (!r.Enabled) li.BackColor = grayBg;
                else if (string.Equals(r.InboundAction, "Block", StringComparison.OrdinalIgnoreCase) || string.Equals(r.OutboundAction, "Block", StringComparison.OrdinalIgnoreCase))
                    li.BackColor = redBg;
                lvLanRules.Items.Add(li);
            }
            lvLanRules.EndUpdate();
        }

        private async Task SaveAndRefreshAsync()
        {
            await Ssh.PushServerConfigAsync(CurrentStatus.Config);
            await ReloadAsync();
        }

        private async Task ToggleAutoAllowLanAsync()
        {
            if (!Ssh.IsAgentInstalled) return;
            CurrentStatus.Config.AllowLocalSubnet = !CurrentStatus.Config.AllowLocalSubnet;
            await SaveAndRefreshAsync();
        }

        private async Task ToggleLanOnlyModeAsync()
        {
            if (!Ssh.IsAgentInstalled) return;
            string target = string.Equals(CurrentStatus.Config.Mode, "LanOnly", StringComparison.OrdinalIgnoreCase) ? "Normal" : "LanOnly";
            await Ssh.SetModeAsync(target);
            await ReloadAsync();
        }

        private async Task ApplySelectedSubnetAsync(bool allowIn, bool allowOut)
        {
            if (lvSubnets.SelectedItems.Count == 0)
            {
                MessageBox.Show(this, Utils.T("Select a subnet row first.", "Hãy chọn một dải mạng Subnet trước."), "LAN Manager");
                return;
            }
            foreach (ListViewItem li in lvSubnets.SelectedItems)
            {
                if (li.Tag is LanSubnetInfo s)
                    LanNetworkHelper.UpsertSubnetRule(CurrentStatus.Config, s.NetworkCidr, allowIn, allowOut, s.InterfaceName);
            }
            await SaveAndRefreshAsync();
        }

        private async Task ApplySpecialsAsync()
        {
            if (!Ssh.IsAgentInstalled) return;
            var ids = SpecialChecks.Where(kv => kv.Value.Checked).Select(kv => kv.Key).ToList();
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? CurrentStatus.Config.ProtectedSshPort;
            LanNetworkHelper.ApplySpecialPresets(CurrentStatus.Config, ids, sshPort, chkLanPingOnly.Checked);
            await SaveAndRefreshAsync();
            MessageBox.Show(this, Utils.T("LAN exceptions applied!", "Đã áp dụng Ngoại lệ mạng LAN thành công!"), "LAN Manager", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private async Task QuickDeviceRuleAsync(string inAction, string outAction)
        {
            if (lvDevices.SelectedItems.Count == 0) return;
            foreach (ListViewItem li in lvDevices.SelectedItems)
            {
                if (li.Tag is not LanNeighborDevice d) continue;
                CurrentStatus.Config.LanRules.RemoveAll(r => string.Equals(r.Address?.Trim(), d.IpAddress, StringComparison.OrdinalIgnoreCase));
                CurrentStatus.Config.LanRules.Insert(0, new LanIpRule
                {
                    Enabled = true,
                    Address = d.IpAddress,
                    Protocol = "any",
                    InboundAction = inAction,
                    OutboundAction = outAction,
                    Note = $"LAN Device {(string.IsNullOrEmpty(d.MacAddress) ? "" : $"({d.MacAddress}) ")}Rule".Trim()
                });
            }
            await SaveAndRefreshAsync();
        }

        private async Task ClearSelectedDeviceRulesAsync()
        {
            if (lvDevices.SelectedItems.Count == 0) return;
            foreach (ListViewItem li in lvDevices.SelectedItems)
                if (li.Tag is LanNeighborDevice d)
                    CurrentStatus.Config.LanRules.RemoveAll(r => string.Equals(r.Address?.Trim(), d.IpAddress, StringComparison.OrdinalIgnoreCase));
            await SaveAndRefreshAsync();
        }

        private async Task OpenDeviceRuleEditorAsync()
        {
            if (lvDevices.SelectedItems.Count != 1 || lvDevices.SelectedItems[0].Tag is not LanNeighborDevice d) return;
            var existing = CurrentStatus.Config.LanRules.FirstOrDefault(r => string.Equals(r.Address?.Trim(), d.IpAddress, StringComparison.OrdinalIgnoreCase));
            var seed = existing ?? new LanIpRule { Enabled = true, Address = d.IpAddress, Protocol = "tcp", InboundAction = "Allow", OutboundAction = "Default", Note = $"LAN Device ({d.IpAddress})" };
            using var dlg = new LanRuleEditorForm(seed, Config, CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            if (existing != null)
            {
                int idx = CurrentStatus.Config.LanRules.IndexOf(existing);
                CurrentStatus.Config.LanRules[idx] = dlg.Result;
            }
            else CurrentStatus.Config.LanRules.Insert(0, dlg.Result);
            await SaveAndRefreshAsync();
        }

        private async Task AddLanRuleAsync()
        {
            using var dlg = new LanRuleEditorForm(null, Config, CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            CurrentStatus.Config.LanRules.Insert(0, dlg.Result);
            await SaveAndRefreshAsync();
        }

        private async Task EditSelectedLanRuleAsync()
        {
            if (lvLanRules.SelectedItems.Count != 1 || lvLanRules.SelectedItems[0].Tag is not LanIpRule r) return;
            using var dlg = new LanRuleEditorForm(r, Config, CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            int idx = CurrentStatus.Config.LanRules.IndexOf(r);
            if (idx >= 0) CurrentStatus.Config.LanRules[idx] = dlg.Result;
            await SaveAndRefreshAsync();
        }

        private async Task ToggleSelectedLanRuleAsync()
        {
            if (lvLanRules.SelectedItems.Count == 0) return;
            foreach (ListViewItem li in lvLanRules.SelectedItems)
                if (li.Tag is LanIpRule r) r.Enabled = !r.Enabled;
            await SaveAndRefreshAsync();
        }

        private async Task DeleteSelectedLanRulesAsync()
        {
            if (lvLanRules.SelectedItems.Count == 0) return;
            var del = new HashSet<LanIpRule>();
            foreach (ListViewItem li in lvLanRules.SelectedItems)
                if (li.Tag is LanIpRule r) del.Add(r);
            CurrentStatus.Config.LanRules.RemoveAll(del.Contains);
            await SaveAndRefreshAsync();
        }
    }
}
