using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class LinuxFwManagerForm : Form
    {
        private readonly MainForm HostCtrl;
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly TextBox txtSearch;
        private readonly Label lblStatus;
        private readonly TabControl tabs;
        private readonly TabPage tpApps, tpPorts, tpIps, tpDom, tpDocker, tpIf, tpSys;
        private readonly ListView lvApps, lvPorts, lvIps, lvDomains, lvDocker, lvIfaces, lvKernel;
        private readonly Label lblDomainStats;
        private readonly bool IsDark;

        private HostStatusSnapshot CurrentStatus = new();
        private List<RemoteNetInterfaceInfo> Interfaces = new();
        private List<DockerPortBinding> DockerBindings = new();
        private string HostsRawText = string.Empty;
        private List<(int LineIndex, string TargetIp, string Domain)> AllDomainEntries = new();
        private List<(int LineIndex, string TargetIp, string Domain)> FilteredDomainEntries = new();
        private int DomainSortColumn = -1;
        private bool DomainSortAscending = true;
        private bool ClosingStarted;

        private bool IsClosingOrDisposed => ClosingStarted || IsDisposed || Disposing;

        private EventHandler AsyncAct(Func<Task> action) => async (_, _) => await RunActionAsync(action);

        private async Task RunActionAsync(Func<Task> action)
        {
            if (IsClosingOrDisposed) return;
            try
            {
                await action();
            }
            catch (ObjectDisposedException)
            {
            }
            catch (Exception ex)
            {
                if (!IsClosingOrDisposed)
                    MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        public LinuxFwManagerForm(MainForm hostCtrl, AppConfig cfg, SshLinuxFwClient ssh, int initialTab = 0)
        {
            HostCtrl = hostCtrl;
            Config = cfg;
            Ssh = ssh;
            IsDark = Utils.IsDarkModeActive(cfg);

            this.Text = Utils.T("LinuxFW Per-App Rules & Firewall Manager", "Quản lý Quy tắc App & Tường lửa LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1080, 630);
            this.MinimumSize = new Size(860, 480);
            this.FormClosing += (_, _) => ClosingStarted = true;

            Controls.Add(new Label { Text = Utils.T("Filter:", "Tìm:"), Location = new Point(12, 14), AutoSize = true });
            txtSearch = new TextBox { Location = new Point(54, 10), Width = 340 };
            Utils.SetPlaceholder(txtSearch, Utils.T("Filter by app, port, IP, container, ipv4/ipv6...", "Lọc theo tên app, cổng, IP, container, ipv4/ipv6..."));
            txtSearch.TextChanged += (_, _) => RenderAll();
            lblStatus = new Label { Location = new Point(406, 14), Size = new Size(662, 18), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };

            tabs = new TabControl { Location = new Point(12, 40), Size = new Size(1056, 502), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };

            // Tab 1: Applications & Services
            tpApps = new TabPage(Utils.T("Applications & Services", "Ứng dụng & Dịch vụ"));
            lvApps = MakeLv();
            lvApps.Columns.Add(Utils.T("Target (App / Service)", "Ứng dụng / Dịch vụ"), 300);
            lvApps.Columns.Add(Utils.T("Type", "Loại"), 95);
            lvApps.Columns.Add(Utils.T("Policy", "Chính sách"), 165);
            lvApps.Columns.Add(Utils.T("Ports / Rules", "Cổng / Quy tắc"), 240);
            lvApps.Columns.Add(Utils.T("Comment", "Ghi chú"), 220);
            lvApps.DoubleClick += AsyncAct(EditSelectedAppAsync);
            tpApps.Controls.Add(BuildTab(lvApps, new[]
            {
                MakeBtn(Utils.T("Add App / Service...", "Thêm App / Dịch vụ..."), AppIcons.AddBitmap, AsyncAct(AddAppAsync)),
                MakeBtn(Utils.T("Edit...", "Sửa..."), AppIcons.EditBitmap, AsyncAct(EditSelectedAppAsync)),
                MakeBtn(Utils.T("Hard Block Selected", "Chặn cứng đã chọn"), AppIcons.RemoveBitmap, AsyncAct(() => SetSelectedAppPolicyAsync("HardBlock"))),
                MakeBtn(Utils.T("Allow Unrestricted", "Mở toàn bộ (Allow)"), AppIcons.AddBitmap, AsyncAct(() => SetSelectedAppPolicyAsync("UnrestrictedTcpUdp"))),
                MakeBtn(Utils.T("On / Off", "Bật / Tắt"), null, AsyncAct(ToggleSelectedAppAsync)),
                MakeBtn(Utils.T("Delete", "Xóa"), AppIcons.RemoveBitmap, AsyncAct(DeleteSelectedAppsAsync))
            }));

            // Tab 2: Ports
            tpPorts = new TabPage(Utils.T("Ports", "Cổng (Ports)"));
            lvPorts = MakeLv(c => c == 0 ? SortColumnKind.Numeric : SortColumnKind.Text);
            lvPorts.Columns.Add(Utils.T("Port / Range", "Cổng"), 135);
            lvPorts.Columns.Add(Utils.T("Scope / App", "Phạm vi / App"), 225);
            lvPorts.Columns.Add(Utils.T("Direction / Proto", "Chiều / Giao thức"), 205);
            lvPorts.Columns.Add(Utils.T("Remote IP / Interface", "IP / Card mạng"), 215);
            lvPorts.Columns.Add(Utils.T("Status / Note", "Trạng thái / Ghi chú"), 230);
            lvPorts.DoubleClick += AsyncAct(EditSelectedPortRuleAsync);
            var ctxPorts = new ContextMenuStrip();
            ctxPorts.Items.Add(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(EditSelectedPortRuleAsync));
            ctxPorts.Items.Add(Utils.T("Duplicate Rule...", "Nhân bản quy tắc..."), AppIcons.AddBitmap, AsyncAct(DuplicateSelectedPortRuleAsync));
            ctxPorts.Items.Add(Utils.T("Toggle Allow / Block", "Đổi Mở / Chặn"), null, AsyncAct(TogglePortRuleActionAsync));
            ctxPorts.Items.Add(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), null, AsyncAct(TogglePortRuleEnabledAsync));
            ctxPorts.Items.Add(new ToolStripSeparator());
            ctxPorts.Items.Add(Utils.T("Delete Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, AsyncAct(RemoveBlockedPortAsync));
            lvPorts.ContextMenuStrip = ctxPorts;
            tpPorts.Controls.Add(BuildTab(lvPorts, new[]
            {
                MakeBtn(Utils.T("Add / Allow Port...", "Mở / Thêm Cổng..."), AppIcons.AddBitmap, AsyncAct(() => AddGlobalPortRuleAsync("Allow"))),
                MakeBtn(Utils.T("Block Port...", "Chặn Cổng..."), AppIcons.RemoveBitmap, AsyncAct(AddBlockedPortAsync)),
                MakeBtn(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(EditSelectedPortRuleAsync)),
                MakeBtn(Utils.T("Duplicate...", "Nhân bản..."), null, AsyncAct(DuplicateSelectedPortRuleAsync)),
                MakeBtn(Utils.T("Toggle Allow/Block", "Đổi Mở/Chặn"), null, AsyncAct(TogglePortRuleActionAsync)),
                MakeBtn(Utils.T("On / Off", "Bật / Tắt"), null, AsyncAct(TogglePortRuleEnabledAsync)),
                MakeBtn(Utils.T("Delete Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, AsyncAct(RemoveBlockedPortAsync)),
                MakeBtn(Utils.T("Import UFW / firewalld", "Nhập từ UFW / firewalld"), AppIcons.RefreshBitmap, AsyncAct(ImportNativeAsync)),
                MakeBtn(Utils.T("Install / Enable UFW-FWD", "Cài / Bật UFW-FWD"), AppIcons.ShieldGreenBitmap, AsyncAct(async () => { await HostCtrl.EnsureOrEnableNativeFirewallFromManagerAsync(this); await ReloadAsync(); }))
            }));

            // Tab 3: IP / CIDR & LAN Rules
            tpIps = new TabPage(Utils.T("IP / LAN Rules", "IP / Mạng LAN"));
            lvIps = MakeLv(c => c == 0 ? SortColumnKind.IpAddress : SortColumnKind.Text);
            lvIps.Columns.Add(Utils.T("IP / Subnet", "IP / Dải mạng"), 210);
            lvIps.Columns.Add(Utils.T("Inbound / Outbound", "Chiều Vào / Chiều Ra"), 230);
            lvIps.Columns.Add(Utils.T("Proto & Ports", "Giao thức & Cổng"), 200);
            lvIps.Columns.Add(Utils.T("Note", "Ghi chú"), 320);
            lvIps.DoubleClick += AsyncAct(EditSelectedIpRuleAsync);
            var ctxIps = new ContextMenuStrip();
            ctxIps.Items.Add(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(EditSelectedIpRuleAsync));
            ctxIps.Items.Add(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), null, AsyncAct(ToggleIpRuleEnabledAsync));
            ctxIps.Items.Add(new ToolStripSeparator());
            ctxIps.Items.Add(Utils.T("Delete Selected", "Xóa quy tắc chọn"), AppIcons.RemoveBitmap, AsyncAct(DeleteSelectedIpsAsync));
            lvIps.ContextMenuStrip = ctxIps;
            tpIps.Controls.Add(BuildTab(lvIps, new[]
            {
                MakeBtn(Utils.T("Block IP (In && Out)...", "Chặn IP (Chiều Vào && Chiều Ra)..."), AppIcons.RemoveBitmap, AsyncAct(() => AddLanRuleAsync("Block"))),
                MakeBtn(Utils.T("Allow IP / LAN...", "Cho phép IP / LAN..."), AppIcons.AddBitmap, AsyncAct(() => AddLanRuleAsync("Allow"))),
                MakeBtn(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(EditSelectedIpRuleAsync)),
                MakeBtn(Utils.T("On / Off", "Bật / Tắt"), null, AsyncAct(ToggleIpRuleEnabledAsync)),
                MakeBtn(Utils.T("Country GeoIP...", "Chặn/Mở Quốc gia (GeoIP)..."), AppIcons.InfoBitmap, AsyncAct(AddGeoIpCountryAsync)),
                MakeBtn(Utils.T("Toggle LAN Auto-Allow", "Bật/Tắt tự mở mạng LAN"), null, AsyncAct(async () => { if (!RequireAgentForFeature("Tự mở mạng LAN", "LAN Auto-Allow")) return; CurrentStatus.Config.AllowLocalSubnet = !CurrentStatus.Config.AllowLocalSubnet; await SaveConfigAsync(); })),
                MakeBtn(Utils.T("Delete Selected", "Xóa quy tắc chọn"), AppIcons.RemoveBitmap, AsyncAct(DeleteSelectedIpsAsync))
            }));

            // Tab 4: Domains
            tpDom = new TabPage(Utils.T("Domains & Blocklists", "Tên miền & Blocklists"));
            lblDomainStats = new Label { Text = "", Location = new Point(8, 6), Size = new Size(1024, 18), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };
            lvDomains = new ListView { Location = new Point(0, 26), Size = new Size(1048, 396), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true, VirtualMode = true };
            Utils.SetDoubleBuffering(lvDomains, true);
            lvDomains.Columns.Add(Utils.T("Domain", "Tên miền"), 390);
            lvDomains.Columns.Add(Utils.T("Redirect IP", "Ánh xạ về IP"), 140);
            lvDomains.Columns.Add(Utils.T("Direction", "Chiều"), 210);
            lvDomains.Columns.Add(Utils.T("Status", "Trạng thái"), 200);
            lvDomains.RetrieveVirtualItem += LvDomains_RetrieveVirtualItem;
            lvDomains.ColumnClick += (_, e) =>
            {
                if (DomainSortColumn == e.Column) DomainSortAscending = !DomainSortAscending;
                else { DomainSortColumn = e.Column; DomainSortAscending = true; }
                RenderDomains();
            };
            var ctxDom = new ContextMenuStrip();
            ctxDom.Items.Add(Utils.T("Block Domain (Out)...", "Chặn tên miền (Chiều Ra)..."), AppIcons.RemoveBitmap, AsyncAct(AddBlockedDomainAsync));
            ctxDom.Items.Add(Utils.T("Unblock Selected", "Bỏ chặn tên miền chọn"), AppIcons.AddBitmap, AsyncAct(RemoveSelectedDomainsAsync));
            ctxDom.Items.Add(Utils.T("On/Off Hosts Blocklist", "Bật/Tắt Hosts Blocklist"), null, AsyncAct(ToggleHostsBlocklistAsync));
            ctxDom.Items.Add(Utils.T("Open Blocklists & URL Editor...", "Mở Trình soạn thảo Blocklists..."), AppIcons.EditBitmap, AsyncAct(async () => { HostCtrl.ShowBlocklists(); await ReloadAsync(); }));
            lvDomains.ContextMenuStrip = ctxDom;

            var domPanel = new Panel { Dock = DockStyle.Fill };
            var domBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 42, Padding = new Padding(4), WrapContents = true };
            domBar.Controls.AddRange(new Control[]
            {
                MakeBtn(Utils.T("Block Domain (Out)...", "Chặn tên miền (Chiều Ra)..."), AppIcons.RemoveBitmap, AsyncAct(AddBlockedDomainAsync)),
                MakeBtn(Utils.T("Unblock Selected", "Bỏ chặn tên miền chọn"), AppIcons.AddBitmap, AsyncAct(RemoveSelectedDomainsAsync)),
                MakeBtn(Utils.T("On/Off Hosts Blocklist", "Bật/Tắt Hosts Blocklist"), null, AsyncAct(ToggleHostsBlocklistAsync)),
                MakeBtn(Utils.T("Full Editor & URL Feeds...", "Trình soạn thảo & URL..."), AppIcons.EditBitmap, AsyncAct(async () => { HostCtrl.ShowBlocklists(); await ReloadAsync(); }))
            });
            domPanel.Controls.AddRange(new Control[] { lblDomainStats, lvDomains, domBar });
            tpDom.Controls.Add(domPanel);

            // Tab 5: Docker Containers
            tpDocker = new TabPage(Utils.T("Docker & Containers", "Docker & Container"));
            lvDocker = MakeLv(c => c == 4 ? SortColumnKind.Numeric : SortColumnKind.Text);
            lvDocker.Columns.Add(Utils.T("Container", "Container"), 145);
            lvDocker.Columns.Add(Utils.T("Image", "Image"), 145);
            lvDocker.Columns.Add(Utils.T("Bridge / Container IP", "Mạng / IP Container"), 170);
            lvDocker.Columns.Add(Utils.T("Container Status", "Trạng thái Container"), 125);
            lvDocker.Columns.Add(Utils.T("Host -> Container Port", "Cổng Host -> Container"), 195);
            lvDocker.Columns.Add(Utils.T("Proto", "Giao thức"), 95);
            lvDocker.Columns.Add(Utils.T("Firewall Rule", "Trạng thái Tường lửa"), 190);
            var ctxDoc = new ContextMenuStrip();
            ctxDoc.Items.Add(Utils.T("Allow Host Port (Anywhere)", "Mở Cổng Host (Cho phép tất cả)"), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("AllowAll")));
            ctxDoc.Items.Add(Utils.T("Allow LAN Only (Block Internet)", "Chỉ cho phép LAN (Chặn Internet)"), null, AsyncAct(() => ApplyDockerPortPolicyAsync("LanOnly")));
            ctxDoc.Items.Add(Utils.T("Block Host Port (Drop at Prerouting)", "Chặn Cổng Host (Chặn trước Docker NAT)"), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("Block")));
            ctxDoc.Items.Add(new ToolStripSeparator());
            ctxDoc.Items.Add(Utils.T("Container Outbound: Block Internet (Keep LAN)", "Container Chiều Ra: Chặn Internet (Giữ LAN)"), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockInternet")));
            ctxDoc.Items.Add(Utils.T("Container Isolate: Block All Traffic", "Cô lập Container: Chặn toàn bộ (BlockAll)"), AppIcons.ShieldRedBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockAll")));
            ctxDoc.Items.Add(Utils.T("Container Outbound: Allow All / Clear Rule", "Container Chiều Ra: Mở lại / Xóa luật Container"), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("Clear")));
            lvDocker.ContextMenuStrip = ctxDoc;
            tpDocker.Controls.Add(BuildTab(lvDocker, new[]
            {
                MakeBtn(Utils.T("Allow Host Port", "Mở Cổng Host"), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("AllowAll"))),
                MakeBtn(Utils.T("Allow LAN Only", "Cổng Host: Chỉ LAN"), null, AsyncAct(() => ApplyDockerPortPolicyAsync("LanOnly"))),
                MakeBtn(Utils.T("Block Host Port", "Chặn Cổng Host"), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("Block"))),
                MakeBtn(Utils.T("Block Container Net", "Chặn Container ra Net"), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockInternet"))),
                MakeBtn(Utils.T("Isolate Container", "Cô lập Container"), AppIcons.ShieldRedBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockAll"))),
                MakeBtn(Utils.T("Clear Container Rule", "Mở Container / Xóa luật"), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("Clear"))),
                MakeBtn(Utils.T("Bridge CIDR...", "Luật Subnet Bridge..."), null, AsyncAct(AddDockerBridgeRuleAsync)),
                MakeBtn(Utils.T("Docker Default Policy...", "Mặc định Docker ra Net..."), null, AsyncAct(CycleDockerDefaultPolicyAsync)),
                MakeBtn(Utils.T("Refresh Docker", "Làm mới"), AppIcons.RefreshBitmap, AsyncAct(ReloadAsync))
            }));

            // Tab 6: Network Interfaces
            tpIf = new TabPage(Utils.T("Network Interfaces", "Card mạng"));
            lvIfaces = MakeLv();
            lvIfaces.Columns.Add(Utils.T("Interface", "Card mạng"), 150);
            lvIfaces.Columns.Add(Utils.T("State", "Trạng thái"), 100);
            lvIfaces.Columns.Add(Utils.T("IP Addresses", "Địa chỉ IP"), 380);
            lvIfaces.Columns.Add(Utils.T("LinuxFW Status", "Trạng thái LinuxFW"), 190);
            lvIfaces.Columns.Add(Utils.T("RX / TX Rate", "Tải / Gửi"), 180);
            tpIf.Controls.Add(BuildTab(lvIfaces, new[]
            {
                MakeBtn(Utils.T("Block Interface", "Chặn Card mạng"), AppIcons.RemoveBitmap, AsyncAct(() => BlockIfaceAsync(true))),
                MakeBtn(Utils.T("Unblock Interface", "Mở lại Card mạng"), AppIcons.AddBitmap, AsyncAct(() => BlockIfaceAsync(false))),
                MakeBtn(Utils.T("VPN Kill Switch ON", "Bật VPN Kill Switch"), AppIcons.ShieldRedBitmap, AsyncAct(() => VpnKillSwitchAsync(true))),
                MakeBtn(Utils.T("VPN Kill Switch OFF", "Tắt VPN Kill Switch"), AppIcons.ShieldGreenBitmap, AsyncAct(() => VpnKillSwitchAsync(false)))
            }));

            // Tab 6: System & Kernel Policy
            tpSys = new TabPage(Utils.T("System & Kernel Policy", "Chính sách & Kernel"));
            lvKernel = MakeLv();
            lvKernel.Columns.Add(Utils.T("Setting / Security Flag", "Tham số bảo mật"), 340);
            lvKernel.Columns.Add(Utils.T("Current Value", "Giá trị hiện tại"), 220);
            lvKernel.Columns.Add(Utils.T("Description", "Ý nghĩa"), 440);
            tpSys.Controls.Add(BuildTab(lvSys: lvKernel, new[]
            {
                MakeBtn(Utils.T("ICMP Ping Policy...", "Chế độ Ping (ICMP)..."), null, AsyncAct(CycleIcmpPingModeAsync)),
                MakeBtn(Utils.T("Toggle Port Scan Protection", "Bật/Tắt chống quét cổng"), null, AsyncAct(async () => { if (!RequireAgentForFeature("Chống quét cổng", "Port Scan Protection")) return; CurrentStatus.Config.EnablePortScanProtect = !CurrentStatus.Config.EnablePortScanProtect; await SaveConfigAsync(); })),
                MakeBtn(Utils.T("Toggle Exe SHA-256 Hash Guard", "Bật/Tắt Hash Guard (SHA-256)"), null, AsyncAct(async () => { if (!RequireAgentForFeature("Hash Guard (SHA-256)", "Executable Hash Guard")) return; CurrentStatus.Config.EnableExeHashGuard = !CurrentStatus.Config.EnableExeHashGuard; await SaveConfigAsync(); })),
                MakeBtn(Utils.T("Toggle Raw Socket Block", "Bật/Tắt chặn Raw Socket"), null, AsyncAct(async () => { if (!RequireAgentForFeature("Chặn Raw Socket", "Raw Socket Block")) return; CurrentStatus.Config.EnableRawSocketBlock = !CurrentStatus.Config.EnableRawSocketBlock; await SaveConfigAsync(); })),
                MakeBtn(Utils.T("Set Protected SSH Port...", "Đổi cổng bảo vệ SSH..."), null, AsyncAct(ChangeProtectedSshPortAsync)),
                MakeBtn(Utils.T("Auto-Ban && Webhook...", "Auto-Ban && Cảnh báo Webhook..."), AppIcons.InfoBitmap, AsyncAct(EditSecurityAutomationAsync)),
                MakeBtn(Utils.T("Toggle Blocklists", "Bật/Tắt Blocklists"), null, AsyncAct(async () => { CurrentStatus.Config.Blocklists.EnableBlocklists = !CurrentStatus.Config.Blocklists.EnableBlocklists; await SaveBlocklistAndHostsAsync(); }))
            }));

            tabs.TabPages.AddRange(new[] { tpApps, tpPorts, tpIps, tpDom, tpDocker, tpIf, tpSys });
            if (initialTab >= 0 && initialTab < tabs.TabPages.Count) tabs.SelectedIndex = initialTab;

            var pnlLegend = Utils.CreateLegendStrip(
                IsDark,
                (Utils.GetBlockedRowBackColor(IsDark), Utils.T("Red: Blocked", "Đỏ: Đang chặn")),
                (IsDark ? Color.FromArgb(30, 30, 30) : SystemColors.Window, Utils.T("No color: Whitelist / Allowed", "Không màu: Cho phép / Whitelist")),
                (Utils.GetDisabledRowBackColor(IsDark), Utils.T("Gray: Disabled", "Xám: Đang tắt")));
            pnlLegend.Location = new Point(12, 548);
            pnlLegend.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;

            int by = 582;
            var btnDiag = new Button { Text = Utils.T("Diagnostics & nftables...", "Giả lập Rule & nftables..."), Location = new Point(12, by), Size = new Size(175, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            btnDiag.Click += (_, _) => { using var d = new DiagnosticsForm(Config, Ssh); d.ShowDialog(this); };
            var btnSnapSync = new Button { Text = Utils.T("Snapshots & Multi-Sync...", "Snapshots & Đồng bộ..."), Location = new Point(195, by), Size = new Size(175, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            btnSnapSync.Click += AsyncAct(async () =>
            {
                using var d = new SnapshotsAndSyncForm(CurrentStatus.Config, Config, Ssh);
                d.ShowDialog(this);
                if (d.RolledBack && !IsClosingOrDisposed) await ReloadAsync();
            });
            var btnExport = new Button { Text = Utils.T("Export JSON...", "Xuất JSON..."), Location = new Point(660, by), Size = new Size(100, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnExport.Click += (_, _) => ExportJson();
            var btnImport = new Button { Text = Utils.T("Import JSON...", "Nhập JSON..."), Location = new Point(768, by), Size = new Size(100, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnImport.Click += AsyncAct(ImportJsonAsync);
            var btnRefresh = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(876, by), Size = new Size(92, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnRefresh.Click += AsyncAct(ReloadAsync);
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(976, by), Size = new Size(92, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { txtSearch, lblStatus, tabs, pnlLegend, btnDiag, btnSnapSync, btnExport, btnImport, btnRefresh, btnClose });
            Utils.ApplyTheme(this, cfg, lvApps, lvPorts, lvIps, lvDomains, lvDocker, lvIfaces, lvKernel);
            _ = ReloadAsync();
        }

        private static ListView MakeLv(Func<int, SortColumnKind>? k = null)
        {
            var lv = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            Utils.SetDoubleBuffering(lv, true); ListViewSortHelper.Attach(lv, k); return lv;
        }
        private static Button MakeBtn(string text, Image? img, EventHandler act)
        {
            var b = new Button { Text = text, Height = 30, AutoSize = true, MinimumSize = new Size(95, 30), UseVisualStyleBackColor = true };
            if (img != null) { b.Image = img; b.TextImageRelation = TextImageRelation.ImageBeforeText; }
            b.Click += act; return b;
        }
        private static Panel BuildTab(ListView lvSys, Button[] btns)
        {
            var p = new Panel { Dock = DockStyle.Fill };
            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = btns.Length > 6 ? 72 : 42, Padding = new Padding(4), WrapContents = true, AutoScroll = false };
            bar.Controls.AddRange(btns); p.Controls.Add(lvSys); p.Controls.Add(bar); return p;
        }

        private static int CaptureTopIndex(ListView lv) => lv.TopItem?.Index ?? -1;

        private static void RestoreTopIndex(ListView lv, int topIdx)
        {
            if (topIdx >= 0 && topIdx < lv.Items.Count)
            {
                try { lv.TopItem = lv.Items[topIdx]; } catch { }
            }
        }

        private async Task ReloadAsync()
        {
            if (IsClosingOrDisposed) return;
            if (!Ssh.IsConnected) { lblStatus.Text = Utils.T("Not connected via SSH.", "Chưa kết nối SSH."); return; }
            try
            {
                CurrentStatus = await Ssh.GetStatusAsync();
                if (IsClosingOrDisposed) return;
                var snapTask = Ssh.GetConnectionsAndInterfacesAsync();
                var dockTask = Ssh.GetDockerBindingsAsync();
                await Task.WhenAll(snapTask, dockTask);
                if (IsClosingOrDisposed) return;
                Interfaces = snapTask.Result.Interfaces;
                DockerBindings = dockTask.Result;
                HostsRawText = BlocklistSyncHelper.EnsureDefaultHostsCache();
                try
                {
                    string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
                    string remoteSection = BlocklistSyncHelper.ExtractCustomBlockSection(remoteEtc);
                    if (!string.IsNullOrWhiteSpace(remoteSection))
                    {
                        HostsRawText = remoteSection;
                        System.IO.File.WriteAllText(AppPaths.HostsBlocklistCachePath, HostsRawText);
                    }
                }
                catch { }
                AllDomainEntries = BlocklistSyncHelper.ParseDomainEntries(HostsRawText);
                if (IsClosingOrDisposed) return;
                string nativeTag = string.IsNullOrEmpty(CurrentStatus.NativeFirewall) ? "none"
                    : (CurrentStatus.NativeTakenOver ? $"{CurrentStatus.NativeFirewall} [Managed]" : CurrentStatus.NativeFirewall);
                if (!Ssh.IsAgentInstalled)
                {
                    int ruleCount = CurrentStatus.Config.LanRules.Count + CurrentStatus.Config.AppExceptions.Sum(x => x.Rules?.Count ?? 0);
                    lblStatus.Text = $"{CurrentStatus.OSPrettyName} | No linuxfw (Native: {nativeTag} | {(CurrentStatus.Mode == "Normal" ? "ACTIVE" : "INACTIVE")}) | {ruleCount} Rule(s) — Use UFW/firewalld Managers for dedicated controls";
                }
                else
                {
                    lblStatus.Text = $"{CurrentStatus.OSPrettyName} | SELinux/AA: {CurrentStatus.SELinuxMode} | Native: {nativeTag} | Mode: {CurrentStatus.Mode} | {CurrentStatus.AppExceptionsCount} App Rules";
                }
                RenderAll();
            }
            catch (ObjectDisposedException) { }
            catch (Exception ex) { if (!IsClosingOrDisposed) lblStatus.Text = ex.Message; }
        }

        private void RenderAll()
        {
            if (IsClosingOrDisposed) return;
            string q = txtSearch.Text.Trim();
            Color redBg = Utils.GetBlockedRowBackColor(IsDark);
            Color grayBg = Utils.GetDisabledRowBackColor(IsDark);
            var cfg = CurrentStatus.Config;

            int appTop = CaptureTopIndex(lvApps);
            lvApps.BeginUpdate(); lvApps.Items.Clear();
            foreach (var ex in cfg.AppExceptions)
            {
                if (q.Length > 0 && ex.Target.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && (ex.Comment ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                string ports = ex.PolicyKind == "RuleList" ? $"{ex.Rules?.Count ?? 0} granular rule(s)"
                    : (ex.PolicyKind == "OnlySpecifiedPorts" ? $"Out[{ex.OutTcpPorts}/{ex.OutUdpPorts}] In[{ex.InTcpPorts}/{ex.InUdpPorts}]" : "*");
                string commentTxt = string.IsNullOrEmpty(ex.ExpectedSha256) ? (ex.Comment ?? "") : $"[SHA256] {ex.Comment}".Trim();
                var li = new ListViewItem(new[] { ex.Target, ex.SubjectKind, ex.PolicyKind, ports, commentTxt }) { Tag = ex };
                if (ex.Disabled) li.BackColor = grayBg;
                else if (ex.PolicyKind == "HardBlock" || (ex.PolicyKind == "RuleList" && ex.Rules != null && ex.Rules.All(r => r.Action == "Block"))) li.BackColor = redBg;
                lvApps.Items.Add(li);
            }
            lvApps.EndUpdate();
            RestoreTopIndex(lvApps, appTop);

            int portTop = CaptureTopIndex(lvPorts);
            lvPorts.BeginUpdate(); lvPorts.Items.Clear();
            foreach (string tok in (cfg.Blocklists.CustomBlockedPorts ?? "").Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string p = tok.Trim();
                bool active = cfg.Blocklists.EnableBlocklists && cfg.Blocklists.EnablePortBlocklist;
                string statusTxt = active ? Utils.T("Blocked (Kernel Blocklist)", "Đang chặn (Blocklist kernel)") : "Disabled";
                if (q.Length > 0 && p.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && statusTxt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                var li = new ListViewItem(new[] { p, Utils.T("Global (All Apps)", "Toàn hệ thống"), "InOut / tcp+udp (IPv4+IPv6)", "*", statusTxt }) { Tag = ("BLOCK_PORT", p) };
                li.BackColor = active ? redBg : grayBg;
                lvPorts.Items.Add(li);
            }
            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.PolicyKind != "RuleList" || ex.Rules == null) continue;
                foreach (var gr in ex.Rules)
                {
                    string portTxt = (!string.IsNullOrEmpty(gr.LocalPorts) && !string.IsNullOrEmpty(gr.RemotePorts))
                        ? $"L:{gr.LocalPorts} R:{gr.RemotePorts}"
                        : (!string.IsNullOrEmpty(gr.LocalPorts) ? gr.LocalPorts! : (gr.RemotePorts ?? ""));
                    if (string.IsNullOrEmpty(portTxt)) continue;
                    string nativeTag = PortRuleHelper.ResolveGranularNativeBackend(ex, gr);
                    string scopeLabel = ex.SubjectKind == "Global"
                        ? (string.IsNullOrEmpty(nativeTag) ? Utils.T("Global (All Apps)", "Toàn hệ thống") : $"{Utils.T("Global", "Toàn hệ thống")} [{nativeTag.ToUpperInvariant()}]")
                        : $"{ex.SubjectKind}: {ex.Target}";
                    string ipFamily = Utils.DescribeRuleIpFamily(gr.RemoteAddresses, ex.SubjectKind);
                    string dirProto = $"{gr.Direction} / {(string.Equals(gr.Protocol, "tcpudp", StringComparison.OrdinalIgnoreCase) ? "tcp+udp" : gr.Protocol)} ({ipFamily})";
                    string remoteCol = string.IsNullOrEmpty(gr.RemoteAddresses) ? "*" : gr.RemoteAddresses!;
                    if (!string.IsNullOrEmpty(gr.InterfaceName)) remoteCol = $"{remoteCol} [{gr.InterfaceName}]";
                    bool isDis = ex.Disabled || gr.Disabled;
                    string noteTxt = string.IsNullOrEmpty(gr.Name) ? (ex.Comment ?? "") : gr.Name!;
                    string rlTag = string.IsNullOrEmpty(gr.RateLimit) ? "" : $" [Limit:{gr.RateLimit}]";
                    string statusTxt = isDis ? $"Disabled ({gr.Action}){rlTag} {noteTxt}".Trim() : $"{gr.Action}{rlTag} {noteTxt}".Trim();
                    if (q.Length > 0
                        && portTxt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                        && scopeLabel.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                        && dirProto.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                        && remoteCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                        && statusTxt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                        continue;
                    var li = new ListViewItem(new[] { portTxt, scopeLabel, dirProto, remoteCol, statusTxt }) { Tag = ("APP_GR", ex.Id, gr.Id) };
                    if (isDis) li.BackColor = grayBg;
                    else if (string.Equals(gr.Action, "Block", StringComparison.OrdinalIgnoreCase)) li.BackColor = redBg;
                    lvPorts.Items.Add(li);
                }
            }
            lvPorts.EndUpdate();
            RestoreTopIndex(lvPorts, portTop);

            int ipTop = CaptureTopIndex(lvIps);
            lvIps.BeginUpdate(); lvIps.Items.Clear();
            if (cfg.AllowLocalSubnet)
                lvIps.Items.Add(new ListViewItem(new[] { "LocalSubnet (LAN)", "Allow In & Out", "any", "Global LAN Auto-Allow" }));
            foreach (var lr in cfg.LanRules)
            {
                string dirCol = $"In:{lr.InboundAction} | Out:{lr.OutboundAction}";
                string protoCol = $"{lr.Protocol} ({lr.InboundPorts}/{lr.OutboundPorts})";
                string noteCol = lr.Enabled ? (lr.Note ?? "") : $"Disabled {lr.Note}".Trim();
                if (q.Length > 0 && lr.Address.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && dirCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && protoCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && noteCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                var li = new ListViewItem(new[] { lr.Address, dirCol, protoCol, noteCol }) { Tag = lr };
                if (!lr.Enabled) li.BackColor = grayBg;
                else if (lr.InboundAction == "Block" || lr.OutboundAction == "Block") li.BackColor = redBg;
                lvIps.Items.Add(li);
            }
            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.PolicyKind != "RuleList" || ex.Rules == null) continue;
                foreach (var gr in ex.Rules)
                {
                    if (string.IsNullOrEmpty(gr.RemoteAddresses)) continue;
                    string pt = !string.IsNullOrEmpty(gr.LocalPorts) ? gr.LocalPorts! : (!string.IsNullOrEmpty(gr.RemotePorts) ? gr.RemotePorts! : "*");
                    bool isDis = ex.Disabled || gr.Disabled;
                    string noteCol = $"{(isDis ? "Disabled " : "")}{(ex.SubjectKind == "Global" ? "Global" : ex.Target)} {gr.Name}".Trim();
                    if (q.Length > 0 && gr.RemoteAddresses!.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && noteCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && pt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                        continue;
                    var li = new ListViewItem(new[] { gr.RemoteAddresses!, $"{gr.Action} ({gr.Direction})", $"{gr.Protocol} ({pt})", noteCol }) { Tag = ("APP_GR_IP", ex.Id, gr.Id) };
                    if (isDis) li.BackColor = grayBg;
                    else if (string.Equals(gr.Action, "Block", StringComparison.OrdinalIgnoreCase)) li.BackColor = redBg;
                    lvIps.Items.Add(li);
                }
            }
            lvIps.EndUpdate();
            RestoreTopIndex(lvIps, ipTop);

            lvIfaces.BeginUpdate(); lvIfaces.Items.Clear();
            var blk = new HashSet<string>(cfg.BlockedInterfaces ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
            foreach (var inf in Interfaces)
            {
                bool b = blk.Contains(inf.Name);
                var li = new ListViewItem(new[] { inf.Name, inf.State, inf.Addresses, b ? Utils.T("Blocked", "Đang chặn") : Utils.T("Allowed", "Bình thường"), $"{Utils.FormatByteRate(inf.RxBps)} / {Utils.FormatByteRate(inf.TxBps)}" }) { Tag = inf };
                if (b) li.BackColor = redBg;
                lvIfaces.Items.Add(li);
            }
            lvIfaces.EndUpdate();

            lvKernel.BeginUpdate(); lvKernel.Items.Clear();
            lvKernel.Items.Add(new ListViewItem(new[] { "Firewall Mode", cfg.Mode, Utils.T("Normal blocks unmatched In & Out", "Normal chặn mặc định cả Chiều Vào & Chiều Ra") }) { BackColor = cfg.Mode == "BlockAll" ? redBg : Color.Empty });
            lvKernel.Items.Add(new ListViewItem(new[] { "Protected SSH Port", cfg.ProtectedSshPort.ToString(), Utils.T("Anti-Lockout kernel accept", "Cổng SSH luôn được bảo vệ") }));
            string icmpDesc = cfg.IcmpPingMode == "BlockAll"
                ? Utils.T("BlockAll (Drop all Ping except loopback)", "Chặn toàn bộ Ping (trừ loopback)")
                : (cfg.IcmpPingMode == "BlockInternet"
                    ? Utils.T("BlockInternet (Allow LAN Ping, block WAN)", "Chặn Ping từ Internet (vẫn cho mạng LAN Ping)")
                    : Utils.T("AllowAll (Permit ICMP/ICMPv6 Ping)", "Cho phép Ping (ICMP/ICMPv6) bình thường"));
            lvKernel.Items.Add(new ListViewItem(new[] { "ICMP Ping Policy (Echo Request)", string.IsNullOrEmpty(cfg.IcmpPingMode) ? "AllowAll" : cfg.IcmpPingMode, icmpDesc }) { BackColor = cfg.IcmpPingMode == "BlockAll" || cfg.IcmpPingMode == "BlockInternet" ? redBg : Color.Empty });
            lvKernel.Items.Add(new ListViewItem(new[] { "Docker Container / Bridge Policies", $"{cfg.DockerRules.Count} rule(s) | Default: {(string.IsNullOrEmpty(cfg.DockerDefaultOutbound) ? "AllowAll" : cfg.DockerDefaultOutbound)}", Utils.T("Per-container / bridge subnet and default Internet/isolation policy", "Kiểm soát container Docker riêng lẻ và chính sách mặc định khi chưa có rule") }));
            lvKernel.Items.Add(new ListViewItem(new[] { "Port Scan Protection", cfg.EnablePortScanProtect ? "Enabled (Blocking)" : "Disabled", Utils.T("Drop NULL/SYN-FIN/invalid scan packets", "Chặn gói dò quét cổng ở kernel nftables") }) { BackColor = cfg.EnablePortScanProtect ? redBg : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "Raw Socket / Non-TCP-UDP Block", cfg.EnableRawSocketBlock ? "Enabled (Blocking)" : "Disabled", Utils.T("Drop raw IP packets outside TCP/UDP/ICMP", "Chặn gói tầng raw ngoài TCP/UDP/ICMP") }) { BackColor = cfg.EnableRawSocketBlock ? redBg : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "Executable SHA-256 Hash Guard", cfg.EnableExeHashGuard ? "Enabled" : "Disabled", Utils.T("Verify binary integrity against rule", "Chặn nếu file binary bị thay đổi") }));
            lvKernel.Items.Add(new ListViewItem(new[] { "Blocklists Master Switch", cfg.Blocklists.EnableBlocklists ? $"Enabled (Ports:{cfg.Blocklists.EnablePortBlocklist}, Hosts:{cfg.Blocklists.EnableHostsBlocklist})" : "Disabled", Utils.T("Global blocklists for Ports, IPs and /etc/hosts", "Công tắc tổng chặn cổng, IP và tên miền") }) { BackColor = cfg.Blocklists.EnableBlocklists ? Color.Empty : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "Auto-Ban Brute-Force", cfg.AutoBan.Enabled ? $"Enabled ({cfg.AutoBan.Threshold} hits/{cfg.AutoBan.WindowSec}s -> {cfg.AutoBan.DurationMins}m)" : "Disabled", Utils.T("Automatically temporary-ban IPs spamming blocked ports", "Tự động cấm IP tấn công dò cổng lặp lại") }) { BackColor = cfg.AutoBan.Enabled ? Color.Empty : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "Security Webhook Alerts", cfg.Webhook.Enabled ? $"Enabled ({(string.IsNullOrEmpty(cfg.Webhook.Url) ? "No URL" : "Configured")})" : "Disabled", Utils.T("Push real-time alerts to Telegram / Discord / Slack", "Đẩy cảnh báo bảo mật về Telegram / Discord / Slack") }) { BackColor = cfg.Webhook.Enabled ? Color.Empty : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "OS / SELinux", $"{CurrentStatus.OSPrettyName} ({CurrentStatus.SELinuxMode})", $"Kernel {CurrentStatus.KernelVersion}" }));
            lvKernel.EndUpdate();
            RenderDocker();
            RenderDomains();
            tpApps.Text = $"{Utils.T("Applications & Services", "Ứng dụng & Dịch vụ")} ({lvApps.Items.Count})";
            tpPorts.Text = $"{Utils.T("Ports", "Cổng (Ports)")} ({lvPorts.Items.Count})";
            tpIps.Text = $"{Utils.T("IP / LAN Rules", "IP / Mạng LAN")} ({lvIps.Items.Count})";
            tpIf.Text = $"{Utils.T("Network Interfaces", "Card mạng")} ({lvIfaces.Items.Count})";
        }

        private void RenderDocker()
        {
            if (IsClosingOrDisposed) return;
            string q = txtSearch.Text.Trim();
            Color redBg = Utils.GetBlockedRowBackColor(IsDark);
            Color grayBg = Utils.GetDisabledRowBackColor(IsDark);
            var cfg = CurrentStatus.Config;

            int dockTop = CaptureTopIndex(lvDocker);
            lvDocker.BeginUpdate();
            lvDocker.Items.Clear();
            foreach (var d in DockerBindings)
            {
                string netTxt = string.IsNullOrEmpty(d.NetworkName) && string.IsNullOrEmpty(d.ContainerIP)
                    ? "-"
                    : $"{d.NetworkName} ({d.ContainerIP})".Trim();
                string portTxt = Utils.FormatDockerPortDisplay(d);
                string protoTxt = Utils.FormatDockerProtoDisplay(d);
                if (q.Length > 0 && d.ContainerName.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && d.Image.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && netTxt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && portTxt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && protoTxt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;

                bool isBlocked = false, isAllowed = false;
                string fwState = d.HostPort <= 0 ? "-" : DescribeDockerPortState(cfg, d.HostPort, d.Protocol, out isBlocked, out isAllowed);
                var docRule = FindMatchingDockerRule(cfg, d.ContainerName, d.ContainerIP);
                if (docRule != null && docRule.Enabled)
                {
                    fwState = d.HostPort <= 0 ? $"Out: {docRule.OutboundPolicy}" : $"{fwState} | Out: {docRule.OutboundPolicy}";
                    if (docRule.OutboundPolicy == "BlockAll" || docRule.OutboundPolicy == "BlockInternet")
                        isBlocked = true;
                }
                var li = new ListViewItem(new[] { d.ContainerName, d.Image, netTxt, d.Status, portTxt, protoTxt, fwState }) { Tag = d };
                if (isBlocked) li.BackColor = redBg;
                else if (d.HostPort <= 0 && docRule == null) li.BackColor = grayBg;
                else if (!isAllowed && cfg.Mode == "BlockAll") li.BackColor = redBg;
                lvDocker.Items.Add(li);
            }
            foreach (var dr in cfg.DockerRules)
            {
                bool alreadyShown = DockerBindings.Any(d => string.Equals(d.ContainerName, dr.ContainerName, StringComparison.OrdinalIgnoreCase));
                if (alreadyShown) continue;
                if (q.Length > 0 && dr.ContainerName.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && dr.Address.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                var li = new ListViewItem(new[]
                {
                    dr.ContainerName, "(Bridge / Subnet Rule)", $"{dr.NetworkName} ({dr.Address})".Trim(),
                    dr.Enabled ? "Rule Active" : "Disabled", "-", "any", $"Out: {dr.OutboundPolicy}"
                }) { Tag = dr };
                if (!dr.Enabled) li.BackColor = grayBg;
                else if (dr.OutboundPolicy == "BlockAll" || dr.OutboundPolicy == "BlockInternet") li.BackColor = redBg;
                lvDocker.Items.Add(li);
            }
            lvDocker.EndUpdate();
            RestoreTopIndex(lvDocker, dockTop);
            tpDocker.Text = $"{Utils.T("Docker & Containers", "Docker & Container")} ({lvDocker.Items.Count})";
        }

        private static DockerContainerRule? FindMatchingDockerRule(LinuxFwServerConfig cfg, string containerName, string containerIp)
        {
            foreach (var dr in cfg.DockerRules)
            {
                if (!string.IsNullOrWhiteSpace(containerName) && string.Equals(dr.ContainerName, containerName, StringComparison.OrdinalIgnoreCase))
                    return dr;
                if (!string.IsNullOrWhiteSpace(containerIp) && string.Equals(dr.Address, containerIp, StringComparison.OrdinalIgnoreCase))
                    return dr;
            }
            return null;
        }

        private bool RequireAgentForFeature(string featureVi, string featureEn)
        {
            if (Ssh.IsAgentInstalled) return true;
            MessageBox.Show(this,
                Utils.T(
                    $"{featureEn} requires linuxfw installed on Linux.\nWithout linuxfw, you can still manage Ports, IP/LAN, Docker Host Ports, and /etc/hosts via UFW / firewalld.",
                    $"Tính năng '{featureVi}' yêu cầu cài đặt linuxfw trên máy chủ Linux.\nKhi chưa cài linuxfw, bạn vẫn quản lý được tab Cổng (Ports), IP/LAN, Cổng Host Docker và /etc/hosts qua UFW / firewalld."),
                "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return false;
        }

        private async Task ApplyDockerContainerPolicyAsync(string policy)
        {
            if (!RequireAgentForFeature("Kiểm soát Container ra Internet / Cô lập", "Container Outbound / Isolation")) return;
            if (lvDocker.SelectedItems.Count == 0) return;
            var cfg = CurrentStatus.Config;
            bool changed = false;

            foreach (ListViewItem li in lvDocker.SelectedItems)
            {
                if (li.Tag is DockerContainerRule existingRule)
                {
                    if (policy == "Clear") cfg.DockerRules.RemoveAll(x => x.Id == existingRule.Id);
                    else { existingRule.OutboundPolicy = policy; existingRule.Enabled = true; }
                    changed = true;
                    continue;
                }
                if (li.Tag is DockerPortBinding d)
                {
                    cfg.DockerRules.RemoveAll(x => string.Equals(x.ContainerName, d.ContainerName, StringComparison.OrdinalIgnoreCase));
                    if (policy != "Clear")
                    {
                        string addr = d.ContainerIP;
                        if (string.IsNullOrWhiteSpace(addr))
                        {
                            addr = PromptSimple(Utils.T("Container IP / Bridge CIDR", "Nhập IP Container hoặc Subnet Bridge"),
                                Utils.T($"Enter IP/CIDR for container '{d.ContainerName}' (e.g. 172.17.0.2):", $"Nhập IP/CIDR của container '{d.ContainerName}' (vd: 172.17.0.2):"), "172.17.0.0/16") ?? "";
                            if (string.IsNullOrWhiteSpace(addr)) continue;
                        }
                        cfg.DockerRules.Add(new DockerContainerRule
                        {
                            Enabled = true,
                            ContainerName = d.ContainerName,
                            NetworkName = d.NetworkName,
                            Address = addr.Trim(),
                            OutboundPolicy = policy,
                            Note = $"Container {policy}"
                        });
                    }
                    changed = true;
                }
            }
            if (changed) await SaveConfigAsync();
        }

        private async Task AddDockerBridgeRuleAsync()
        {
            if (!RequireAgentForFeature("Luật Subnet Bridge Docker", "Docker Bridge Subnet Rule")) return;
            string? cidr = PromptSimple(
                Utils.T("Docker Bridge Subnet Rule", "Thêm quy tắc Docker Bridge / Subnet"),
                Utils.T("Enter Docker bridge IP or CIDR (e.g. 172.18.0.0/16):", "Nhập IP container hoặc dải mạng Bridge Docker (vd: 172.18.0.0/16):"),
                "172.17.0.0/16");
            if (string.IsNullOrWhiteSpace(cidr)) return;
            var res = MessageBox.Show(this,
                Utils.T("Yes = Block Internet (Keep LAN / internal bridge)\nNo = BlockAll (Complete isolation)\nCancel = Abort",
                        "Yes = Chặn ra Internet (Vẫn cho phép mạng LAN / bridge nội bộ)\nNo = Cô lập hoàn toàn (BlockAll)\nCancel = Hủy"),
                "LinuxFW Controller", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (res == DialogResult.Cancel) return;
            string policy = res == DialogResult.Yes ? "BlockInternet" : "BlockAll";
            CurrentStatus.Config.DockerRules.Add(new DockerContainerRule
            {
                Enabled = true,
                ContainerName = $"bridge:{cidr.Trim()}",
                NetworkName = "docker-bridge",
                Address = cidr.Trim(),
                OutboundPolicy = policy,
                Note = $"Bridge Subnet ({policy})"
            });
            await SaveConfigAsync();
        }

        private async Task CycleIcmpPingModeAsync()
        {
            if (!RequireAgentForFeature("Chế độ Ping (ICMP)", "ICMP Ping Policy")) return;
            string cur = CurrentStatus.Config.IcmpPingMode;
            string next = cur == "AllowAll" || string.IsNullOrEmpty(cur)
                ? "BlockInternet"
                : (cur == "BlockInternet" ? "BlockAll" : "AllowAll");
            CurrentStatus.Config.IcmpPingMode = next;
            await SaveConfigAsync();
        }

        private async Task CycleDockerDefaultPolicyAsync()
        {
            if (!RequireAgentForFeature("Chính sách mặc định Docker ra Net", "Docker Default Outbound Policy")) return;
            string cur = CurrentStatus.Config.DockerDefaultOutbound ?? "AllowAll";
            string next = string.IsNullOrEmpty(cur) || cur == "AllowAll"
                ? "BlockInternet"
                : (cur == "BlockInternet" ? "BlockAll" : "AllowAll");
            CurrentStatus.Config.DockerDefaultOutbound = next;
            await SaveConfigAsync();
            if (!IsClosingOrDisposed)
                MessageBox.Show(this, Utils.T($"Docker default outbound policy set to: {next}", $"Đã đổi chính sách mặc định Docker (container chưa có luật riêng) thành: {next}"), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private static string DescribeDockerPortState(LinuxFwServerConfig cfg, int port, string proto, out bool isBlocked, out bool isAllowed)
        {
            isBlocked = false; isAllowed = false;
            if (cfg.Blocklists.EnableBlocklists && cfg.Blocklists.EnablePortBlocklist && LinuxRuleDiagnostics.MatchesPortSpec(port, cfg.Blocklists.CustomBlockedPorts ?? ""))
            {
                isBlocked = true;
                return "Blocked (Blocklist)";
            }
            bool hasAllow = false, hasBlock = false, lanOnly = false;
            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.Disabled || ex.SubjectKind != "Global" || ex.PolicyKind != "RuleList" || ex.Rules == null) continue;
                foreach (var gr in ex.Rules)
                {
                    if (gr.Disabled || (gr.Direction != "In" && gr.Direction != "InOut")) continue;
                    if (!string.Equals(gr.Protocol, "any", StringComparison.OrdinalIgnoreCase) && !string.Equals(gr.Protocol, "tcpudp", StringComparison.OrdinalIgnoreCase) && !string.Equals(gr.Protocol, proto, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!LinuxRuleDiagnostics.MatchesPortSpec(port, gr.LocalPorts ?? "")) continue;
                    if (string.Equals(gr.Action, "Block", StringComparison.OrdinalIgnoreCase)) hasBlock = true;
                    else if (string.Equals(gr.Action, "Allow", StringComparison.OrdinalIgnoreCase))
                    {
                        hasAllow = true;
                        if (string.Equals(gr.RemoteAddresses, "LocalSubnet", StringComparison.OrdinalIgnoreCase)) lanOnly = true;
                    }
                }
            }
            if (hasBlock && lanOnly) { isAllowed = true; return "LAN Only (Block Internet)"; }
            if (hasBlock) { isBlocked = true; return "Blocked (Rule)"; }
            if (hasAllow) { isAllowed = true; return "Allowed (Rule)"; }
            return cfg.AllowLocalSubnet ? "LAN Only / Net Blocked" : "Blocked by Default (Normal)";
        }

        private async Task ApplyDockerPortPolicyAsync(string policy)
        {
            if (lvDocker.SelectedItems.Count == 0) return;
            var targets = new List<DockerPortBinding>();
            foreach (ListViewItem li in lvDocker.SelectedItems)
                if (li.Tag is DockerPortBinding d && d.HostPort > 0) targets.Add(d);
            if (targets.Count == 0) return;

            var cfg = CurrentStatus.Config;
            string nb = PortRuleHelper.ResolveDefaultNativeBackend(CurrentStatus);
            foreach (var d in targets)
            {
                string pStr = d.HostPort.ToString();
                // Remove prior conflicting global rules for this exact port
                foreach (var ex in cfg.AppExceptions)
                {
                    if (ex.SubjectKind == "Global" && ex.PolicyKind == "RuleList" && ex.Rules != null)
                        ex.Rules.RemoveAll(r => (r.Direction == "In" || r.Direction == "InOut") && string.Equals((r.LocalPorts ?? "").Trim(), pStr, StringComparison.Ordinal));
                }
                if (!string.IsNullOrEmpty(cfg.Blocklists.CustomBlockedPorts))
                {
                    var kept = cfg.Blocklists.CustomBlockedPorts.Split(',').Select(x => x.Trim()).Where(x => !string.Equals(x, pStr, StringComparison.Ordinal));
                    cfg.Blocklists.CustomBlockedPorts = string.Join(",", kept);
                }

                if (policy == "AllowAll")
                {
                    PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                    {
                        Action = "Allow", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                        LocalPorts = pStr, RemoteAddresses = "*", NativeBackend = nb, Name = $"Docker: {d.ContainerName}"
                    });
                }
                else if (policy == "LanOnly")
                {
                    PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                    {
                        Action = "Allow", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                        LocalPorts = pStr, RemoteAddresses = "LocalSubnet", Name = $"Docker LAN: {d.ContainerName}"
                    });
                    PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                    {
                        Action = "Block", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                        LocalPorts = pStr, RemoteAddresses = "*", NativeBackend = nb, Name = $"Docker NetBlock: {d.ContainerName}"
                    });
                }
                else if (policy == "Block")
                {
                    PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                    {
                        Action = "Block", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                        LocalPorts = pStr, RemoteAddresses = "*", NativeBackend = nb, Name = $"Docker Block: {d.ContainerName}"
                    });
                }
            }
            await SaveConfigAsync();
        }

        private void RenderDomains()
        {
            if (IsClosingOrDisposed) return;
            string q = txtSearch.Text.Trim();
            if (q.Length == 0)
            {
                FilteredDomainEntries = new List<(int, string, string)>(AllDomainEntries);
            }
            else
            {
                var list = new List<(int, string, string)>();
                foreach (var it in AllDomainEntries)
                {
                    if (it.Domain.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 || it.TargetIp.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                        list.Add(it);
                }
                FilteredDomainEntries = list;
            }

            if (DomainSortColumn >= 0)
            {
                FilteredDomainEntries.Sort((a, b) =>
                {
                    int cmp = DomainSortColumn switch
                    {
                        0 => string.Compare(a.Domain, b.Domain, StringComparison.OrdinalIgnoreCase),
                        1 => string.Compare(a.TargetIp, b.TargetIp, StringComparison.OrdinalIgnoreCase),
                        _ => a.LineIndex.CompareTo(b.LineIndex)
                    };
                    if (cmp == 0) cmp = string.Compare(a.Domain, b.Domain, StringComparison.OrdinalIgnoreCase);
                    return DomainSortAscending ? cmp : -cmp;
                });
            }

            lvDomains.BeginUpdate();
            lvDomains.VirtualListSize = FilteredDomainEntries.Count;
            lvDomains.EndUpdate();
            lvDomains.Invalidate();

            bool active = CurrentStatus.Config.Blocklists.EnableBlocklists && CurrentStatus.Config.Blocklists.EnableHostsBlocklist;
            lblDomainStats.Text = Utils.T(
                $"{(active ? "Active" : "Disabled")}   |   Total: {AllDomainEntries.Count:N0}   |   Showing: {FilteredDomainEntries.Count:N0}",
                $"{(active ? "Đang bật" : "Đang tắt")}   |   Tổng: {AllDomainEntries.Count:N0}   |   Đang hiện: {FilteredDomainEntries.Count:N0}");
            tpDom.Text = $"{Utils.T("Domains & Blocklists", "Tên miền & Blocklists")} ({AllDomainEntries.Count:N0})";
        }

        private void LvDomains_RetrieveVirtualItem(object? sender, RetrieveVirtualItemEventArgs e)
        {
            if (e.ItemIndex < 0 || e.ItemIndex >= FilteredDomainEntries.Count)
            {
                e.Item = new ListViewItem(string.Empty);
                return;
            }
            var entry = FilteredDomainEntries[e.ItemIndex];
            bool active = CurrentStatus.Config.Blocklists.EnableBlocklists && CurrentStatus.Config.Blocklists.EnableHostsBlocklist;
            var li = new ListViewItem(entry.Domain)
            {
                BackColor = active ? Utils.GetBlockedRowBackColor(IsDark) : Utils.GetDisabledRowBackColor(IsDark)
            };
            li.SubItems.Add(entry.TargetIp);
            li.SubItems.Add(Utils.T("Outbound DNS (/etc/hosts)", "Chiều Ra (Phân giải DNS)"));
            li.SubItems.Add(active ? Utils.T("Blocked", "Đang chặn") : Utils.T("Disabled", "Đang tắt"));
            e.Item = li;
        }

        private async Task AddBlockedDomainAsync()
        {
            string? input = PromptSimple(
                Utils.T("Block Domain (Outbound DNS)", "Chặn tên miền (Chiều Ra)"),
                Utils.T("Enter domain name (e.g. ads.example.com):", "Nhập tên miền cần chặn (vd: ads.example.com):"),
                string.Empty);
            if (string.IsNullOrWhiteSpace(input)) return;

            string updated = BlocklistSyncHelper.AddDomainLine(HostsRawText, input!, out bool dup, out string dom);
            if (dup)
            {
                MessageBox.Show(this, Utils.T($"'{dom}' is already blocked.", $"'{dom}' đã có trong danh sách chặn."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            HostsRawText = updated.Replace("\r\n", "\n");
            System.IO.File.WriteAllText(AppPaths.HostsBlocklistCachePath, HostsRawText);
            CurrentStatus.Config.Blocklists.EnableBlocklists = true;
            CurrentStatus.Config.Blocklists.EnableHostsBlocklist = true;
            await Ssh.PushServerConfigAsync(CurrentStatus.Config);
            string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
            await Ssh.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, HostsRawText, true));
            await ReloadAsync();
        }

        private async Task RemoveSelectedDomainsAsync()
        {
            if (lvDomains.SelectedIndices.Count == 0) return;
            var lineSet = new HashSet<int>();
            foreach (int idx in lvDomains.SelectedIndices)
                if (idx >= 0 && idx < FilteredDomainEntries.Count) lineSet.Add(FilteredDomainEntries[idx].LineIndex);
            if (lineSet.Count == 0) return;

            var kept = new List<string>();
            using (var sr = new System.IO.StringReader(HostsRawText))
            {
                string? line;
                int lineIdx = 0;
                while ((line = sr.ReadLine()) != null)
                {
                    if (!lineSet.Contains(lineIdx)) kept.Add(line);
                    lineIdx++;
                }
            }

            HostsRawText = string.Join("\n", kept);
            System.IO.File.WriteAllText(AppPaths.HostsBlocklistCachePath, HostsRawText);
            bool active = CurrentStatus.Config.Blocklists.EnableBlocklists && CurrentStatus.Config.Blocklists.EnableHostsBlocklist;
            string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
            await Ssh.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, HostsRawText, active));
            await ReloadAsync();
        }

        private async Task SaveBlocklistAndHostsAsync()
        {
            await Ssh.PushServerConfigAsync(CurrentStatus.Config);
            bool active = CurrentStatus.Config.Blocklists.EnableBlocklists && CurrentStatus.Config.Blocklists.EnableHostsBlocklist;
            string remoteEtc = await Ssh.ReadRemoteFileAsync("/etc/hosts");
            await Ssh.WriteRemoteFileAsync("/etc/hosts", BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(remoteEtc, HostsRawText, active));
            await ReloadAsync();
        }

        private async Task ToggleHostsBlocklistAsync()
        {
            CurrentStatus.Config.Blocklists.EnableBlocklists = true;
            CurrentStatus.Config.Blocklists.EnableHostsBlocklist = !CurrentStatus.Config.Blocklists.EnableHostsBlocklist;
            await SaveBlocklistAndHostsAsync();
        }

        private async Task SaveConfigAsync()
        {
            if (IsClosingOrDisposed) return;
            if (Config.AutoBackupOnChange) PortableBackupHelper.AutoRotateBackup();
            await Ssh.PushServerConfigAsync(CurrentStatus.Config);
            if (!IsClosingOrDisposed) await ReloadAsync();
        }

        private async Task AddAppAsync()
        {
            if (!RequireAgentForFeature("Quy tắc theo từng Ứng dụng / Dịch vụ", "Per-App / Service Rules")) return;
            using var dlg = new AppExceptionEditorForm(null, Config, Ssh);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            CurrentStatus.Config.AppExceptions.Add(dlg.Result);
            PromptEnableHashGuardIfNeeded(dlg.Result);
            await SaveConfigAsync();
        }

        private async Task EditSelectedAppAsync()
        {
            if (!RequireAgentForFeature("Sửa quy tắc theo Ứng dụng", "Edit Per-App Rules")) return;
            if (lvApps.SelectedItems.Count != 1 || lvApps.SelectedItems[0].Tag is not AppException ex) return;
            using var dlg = new AppExceptionEditorForm(ex, Config, Ssh);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            int idx = CurrentStatus.Config.AppExceptions.FindIndex(x => x.Id == ex.Id);
            if (idx >= 0) CurrentStatus.Config.AppExceptions[idx] = dlg.Result;
            PromptEnableHashGuardIfNeeded(dlg.Result);
            await SaveConfigAsync();
        }

        private void PromptEnableHashGuardIfNeeded(AppException ex)
        {
            if (!string.IsNullOrEmpty(ex.ExpectedSha256) && !CurrentStatus.Config.EnableExeHashGuard)
            {
                if (MessageBox.Show(this, Utils.T("You pinned an Expected SHA-256 hash on this rule, but 'Executable SHA-256 Hash Guard' is currently OFF.\nEnable Hash Guard globally now?", "Bạn vừa ghim mã SHA-256 cho ứng dụng này nhưng 'Hash Guard (SHA-256)' đang TẮT.\nBật Hash Guard ngay để quy tắc có hiệu lực?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                    CurrentStatus.Config.EnableExeHashGuard = true;
            }
        }

        private async Task AddGeoIpCountryAsync()
        {
            using var dlg = new GeoIpCountryDialog(Config, !Ssh.IsAgentInstalled);
            if (dlg.ShowDialog(this) != DialogResult.OK || dlg.CreatedRules.Count == 0) return;
            CurrentStatus.Config.LanRules.AddRange(dlg.CreatedRules);
            await SaveConfigAsync();
        }

        private async Task EditSecurityAutomationAsync()
        {
            if (!RequireAgentForFeature("Auto-Ban & Cảnh báo Webhook", "Auto-Ban & Webhook")) return;
            using var dlg = new SecurityAutomationForm(CurrentStatus.Config, Config, Ssh);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            await SaveConfigAsync();
        }

        private async Task ChangeProtectedSshPortAsync()
        {
            if (!RequireAgentForFeature("Cổng bảo vệ SSH LinuxFW", "Protected SSH Port")) return;
            string? val = PromptSimple(Utils.T("Protected SSH Port", "Cổng bảo vệ SSH"), Utils.T("Enter SSH port (1-65535):", "Nhập số cổng SSH (1-65535):"), CurrentStatus.Config.ProtectedSshPort.ToString());
            if (!int.TryParse(val?.Trim(), out int p) || p < 1 || p > 65535) return;
            CurrentStatus.Config.ProtectedSshPort = p;
            await SaveConfigAsync();
        }

        private async Task SetSelectedAppPolicyAsync(string pol)
        {
            if (!RequireAgentForFeature("Chính sách theo Ứng dụng", "Per-App Policy")) return;
            if (lvApps.SelectedItems.Count == 0) return;
            foreach (ListViewItem li in lvApps.SelectedItems)
                if (li.Tag is AppException ex) { ex.PolicyKind = pol; ex.Disabled = false; }
            await SaveConfigAsync();
        }

        private async Task ToggleSelectedAppAsync()
        {
            if (lvApps.SelectedItems.Count == 0) return;
            foreach (ListViewItem li in lvApps.SelectedItems)
                if (li.Tag is AppException ex) ex.Disabled = !ex.Disabled;
            await SaveConfigAsync();
        }

        private async Task DeleteSelectedAppsAsync()
        {
            if (lvApps.SelectedItems.Count == 0) return;
            var ids = new HashSet<string>();
            foreach (ListViewItem li in lvApps.SelectedItems) if (li.Tag is AppException ex) ids.Add(ex.Id);
            CurrentStatus.Config.AppExceptions.RemoveAll(x => ids.Contains(x.Id));
            await SaveConfigAsync();
        }

        private PortRuleEditModel? BuildEditModelFromTag(object? tag)
        {
            if (tag is ValueTuple<string, string> bp && bp.Item1 == "BLOCK_PORT")
            {
                return new PortRuleEditModel
                {
                    IsKernelBlocklist = true,
                    Action = "Block",
                    SubjectKind = "Global",
                    Target = "*",
                    Direction = "InOut",
                    Protocol = "tcpudp",
                    LocalPorts = bp.Item2,
                    RemoteAddresses = "*",
                    Name = Utils.T("Kernel Port Blocklist", "Chặn cứng cổng Blocklist")
                };
            }
            if (tag is ValueTuple<string, string, string> ag && (ag.Item1 == "APP_GR" || ag.Item1 == "APP_GR_IP"))
            {
                var ex = CurrentStatus.Config.AppExceptions.FirstOrDefault(x => x.Id == ag.Item2);
                var gr = ex?.Rules?.FirstOrDefault(r => r.Id == ag.Item3);
                if (ex == null || gr == null) return null;
                return new PortRuleEditModel
                {
                    IsKernelBlocklist = false,
                    Disabled = gr.Disabled,
                    Action = gr.Action,
                    SubjectKind = ex.SubjectKind,
                    Target = ex.Target,
                    Direction = gr.Direction,
                    Protocol = gr.Protocol,
                    LocalPorts = gr.LocalPorts ?? "",
                    RemotePorts = gr.RemotePorts ?? "",
                    RemoteAddresses = string.IsNullOrWhiteSpace(gr.RemoteAddresses) ? "*" : gr.RemoteAddresses!,
                    InterfaceName = gr.InterfaceName ?? "",
                    RateLimit = gr.RateLimit ?? "",
                    NativeBackend = PortRuleHelper.ResolveGranularNativeBackend(ex, gr),
                    Name = gr.Name ?? ""
                };
            }
            return null;
        }

        private async Task AddGlobalPortRuleAsync(string action)
        {
            var seed = new PortRuleEditModel
            {
                Action = action,
                SubjectKind = "Global",
                Target = "*",
                Direction = "In",
                Protocol = "tcp",
                LocalPorts = "8080",
                RemoteAddresses = "*",
                NativeBackend = PortRuleHelper.ResolveDefaultNativeBackend(CurrentStatus),
                Name = $"Manual {action} Port"
            };
            using var dlg = new PortRuleEditorForm(seed, Interfaces, Config, isDuplicate: false, hostStatus: CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            PortRuleHelper.ApplyEdit(CurrentStatus.Config, null, dlg.Result);
            await SaveConfigAsync();
        }

        private async Task EditSelectedPortRuleAsync()
        {
            if (lvPorts.SelectedItems.Count != 1) return;
            object? tag = lvPorts.SelectedItems[0].Tag;
            var model = BuildEditModelFromTag(tag);
            if (model == null) return;
            using var dlg = new PortRuleEditorForm(model, Interfaces, Config, isDuplicate: false, hostStatus: CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            PortRuleHelper.ApplyEdit(CurrentStatus.Config, tag, dlg.Result);
            await SaveConfigAsync();
        }

        private async Task DuplicateSelectedPortRuleAsync()
        {
            if (lvPorts.SelectedItems.Count != 1) return;
            var model = BuildEditModelFromTag(lvPorts.SelectedItems[0].Tag);
            if (model == null) return;
            using var dlg = new PortRuleEditorForm(model, Interfaces, Config, isDuplicate: true, hostStatus: CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            PortRuleHelper.ApplyEdit(CurrentStatus.Config, null, dlg.Result);
            await SaveConfigAsync();
        }

        private async Task TogglePortRuleActionAsync()
        {
            if (lvPorts.SelectedItems.Count == 0) return;
            bool changed = false;
            foreach (ListViewItem li in lvPorts.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string, string> tag && tag.Item1 == "APP_GR")
                {
                    var gr = CurrentStatus.Config.AppExceptions.FirstOrDefault(x => x.Id == tag.Item2)?.Rules?.FirstOrDefault(r => r.Id == tag.Item3);
                    if (gr != null) { gr.Action = string.Equals(gr.Action, "Allow", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow"; changed = true; }
                }
            }
            if (changed) await SaveConfigAsync();
        }

        private async Task TogglePortRuleEnabledAsync()
        {
            if (lvPorts.SelectedItems.Count == 0) return;
            bool changed = false;
            foreach (ListViewItem li in lvPorts.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string, string> tag && tag.Item1 == "APP_GR")
                {
                    var gr = CurrentStatus.Config.AppExceptions.FirstOrDefault(x => x.Id == tag.Item2)?.Rules?.FirstOrDefault(r => r.Id == tag.Item3);
                    if (gr != null) { gr.Disabled = !gr.Disabled; changed = true; }
                }
            }
            if (changed) await SaveConfigAsync();
        }

        private async Task ImportNativeAsync()
        {
            if (!Ssh.IsConnected || IsClosingOrDisposed) return;
            try
            {
                string outTxt = await Ssh.ImportNativeRulesAsync();
                if (IsClosingOrDisposed) return;
                await ReloadAsync();
                if (!IsClosingOrDisposed)
                    MessageBox.Show(this, Utils.T($"Imported rules from UFW / firewalld.\n{outTxt}", $"Đã đồng bộ quy tắc từ UFW / firewalld.\n{outTxt}"), "LinuxFW", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (ObjectDisposedException) { }
            catch (Exception ex) { if (!IsClosingOrDisposed) MessageBox.Show(this, ex.Message, "LinuxFW", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        }

        private async Task AddBlockedPortAsync()
        {
            var seed = new PortRuleEditModel
            {
                IsKernelBlocklist = false,
                Action = "Block",
                SubjectKind = "Global",
                Target = "*",
                Direction = "InOut",
                Protocol = "tcpudp",
                LocalPorts = "",
                RemoteAddresses = "*",
                NativeBackend = PortRuleHelper.ResolveDefaultNativeBackend(CurrentStatus),
                Name = "Blocked Port"
            };
            using var dlg = new PortRuleEditorForm(seed, Interfaces, Config, isDuplicate: false, hostStatus: CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            PortRuleHelper.ApplyEdit(CurrentStatus.Config, null, dlg.Result);
            await SaveConfigAsync();
        }

        private bool ConfirmDeleteIfNativeSshRule(IEnumerable<ListViewItem> selectedItems)
        {
            if (Ssh.IsAgentInstalled) return true;
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
            string sshTxt = sshPort.ToString();
            foreach (ListViewItem li in selectedItems)
            {
                if (li.Tag is ValueTuple<string, string, string> g && g.Item1 == "APP_GR")
                {
                    var gr = CurrentStatus.Config.AppExceptions.FirstOrDefault(x => x.Id == g.Item2)?.Rules?.FirstOrDefault(r => r.Id == g.Item3);
                    if (gr != null && string.Equals(gr.Action, "Allow", StringComparison.OrdinalIgnoreCase))
                    {
                        string lp = (gr.LocalPorts ?? "").Trim();
                        string nm = (gr.Name ?? "").Trim();
                        if (LinuxRuleDiagnostics.MatchesPortSpec(sshPort, lp) || LinuxRuleDiagnostics.MatchesPortSpec(22, lp)
                            || nm.IndexOf("OpenSSH", StringComparison.OrdinalIgnoreCase) >= 0
                            || nm.IndexOf("service: ssh", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            return MessageBox.Show(this,
                                Utils.T($"WARNING (Native Firewall Mode): You are about to delete a rule that may allow SSH access (port {sshTxt}).\nDeleting the last SSH allow rule on UFW / firewalld can immediately lock you out of this server!\n\nDelete anyway?",
                                        $"CẢNH BÁO MẤT KẾT NỐI SSH (Chế độ Native): Quy tắc sắp xóa có thể đang mở quyền truy cập SSH (cổng {sshTxt}).\nỞ chế độ UFW / firewalld trực tiếp, xóa mất quy tắc SSH cuối cùng sẽ làm bạn mất kết nối ngay lập tức!\n\nVẫn chắc chắn xóa?"),
                                "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
                        }
                    }
                }
            }
            return true;
        }

        private async Task RemoveBlockedPortAsync()
        {
            if (lvPorts.SelectedItems.Count == 0) return;
            if (!ConfirmDeleteIfNativeSshRule(lvPorts.SelectedItems.Cast<ListViewItem>())) return;
            var rem = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (ListViewItem li in lvPorts.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string> t) rem.Add(t.Item2);
                else if (li.Tag is ValueTuple<string, string, string> g && g.Item1 == "APP_GR")
                {
                    var ex = CurrentStatus.Config.AppExceptions.FirstOrDefault(x => x.Id == g.Item2);
                    ex?.Rules?.RemoveAll(r => r.Id == g.Item3);
                    if (ex != null && ex.Rules != null && ex.Rules.Count == 0 && ex.PolicyKind == "RuleList")
                        CurrentStatus.Config.AppExceptions.Remove(ex);
                }
            }
            if (rem.Count > 0)
            {
                var kept = (CurrentStatus.Config.Blocklists.CustomBlockedPorts ?? "").Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => !rem.Contains(x));
                CurrentStatus.Config.Blocklists.CustomBlockedPorts = string.Join(",", kept);
            }
            await SaveConfigAsync();
        }

        private async Task AddLanRuleAsync(string action)
        {
            var seed = new LanIpRule
            {
                Enabled = true,
                Protocol = "any",
                InboundAction = action,
                OutboundAction = action,
                NativeBackend = PortRuleHelper.ResolveDefaultNativeBackend(CurrentStatus),
                Note = $"Manual {action}"
            };
            using var dlg = new LanRuleEditorForm(seed, Config, CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            CurrentStatus.Config.LanRules.Add(dlg.Result);
            await SaveConfigAsync();
        }

        private async Task EditSelectedIpRuleAsync()
        {
            if (lvIps.SelectedItems.Count != 1) return;
            object? tag = lvIps.SelectedItems[0].Tag;
            if (tag is LanIpRule lr)
            {
                using var dlg = new LanRuleEditorForm(lr, Config, CurrentStatus);
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                int idx = CurrentStatus.Config.LanRules.FindIndex(x => x.Id == lr.Id);
                if (idx >= 0) CurrentStatus.Config.LanRules[idx] = dlg.Result;
                await SaveConfigAsync();
                return;
            }
            if (tag is ValueTuple<string, string, string> ag && ag.Item1 == "APP_GR_IP")
            {
                var model = BuildEditModelFromTag(tag);
                if (model == null) return;
                using var dlg = new PortRuleEditorForm(model, Interfaces, Config, isDuplicate: false, hostStatus: CurrentStatus);
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                PortRuleHelper.ApplyEdit(CurrentStatus.Config, tag, dlg.Result);
                await SaveConfigAsync();
            }
        }

        private async Task ToggleIpRuleEnabledAsync()
        {
            if (lvIps.SelectedItems.Count == 0) return;
            bool changed = false;
            foreach (ListViewItem li in lvIps.SelectedItems)
            {
                if (li.Tag is LanIpRule lr)
                {
                    lr.Enabled = !lr.Enabled;
                    changed = true;
                }
                else if (li.Tag is ValueTuple<string, string, string> ag && ag.Item1 == "APP_GR_IP")
                {
                    var gr = CurrentStatus.Config.AppExceptions.FirstOrDefault(x => x.Id == ag.Item2)?.Rules?.FirstOrDefault(r => r.Id == ag.Item3);
                    if (gr != null) { gr.Disabled = !gr.Disabled; changed = true; }
                }
            }
            if (changed) await SaveConfigAsync();
        }

        private async Task DeleteSelectedIpsAsync()
        {
            if (lvIps.SelectedItems.Count == 0) return;
            var ids = new HashSet<string>();
            foreach (ListViewItem li in lvIps.SelectedItems)
            {
                if (li.Tag is LanIpRule lr) ids.Add(lr.Id);
                else if (li.Tag is ValueTuple<string, string, string> g && g.Item1 == "APP_GR_IP")
                {
                    var ex = CurrentStatus.Config.AppExceptions.FirstOrDefault(x => x.Id == g.Item2);
                    ex?.Rules?.RemoveAll(r => r.Id == g.Item3);
                    if (ex != null && ex.Rules != null && ex.Rules.Count == 0 && ex.PolicyKind == "RuleList")
                        CurrentStatus.Config.AppExceptions.Remove(ex);
                }
            }
            CurrentStatus.Config.LanRules.RemoveAll(x => ids.Contains(x.Id));
            await SaveConfigAsync();
        }

        private async Task BlockIfaceAsync(bool block)
        {
            if (!RequireAgentForFeature("Chặn theo Card mạng", "Interface Blocking")) return;
            if (lvIfaces.SelectedItems.Count == 0) return;
            if (block)
            {
                var names = new List<string>();
                foreach (ListViewItem li in lvIfaces.SelectedItems)
                    if (li.Tag is RemoteNetInterfaceInfo inf && !string.Equals(inf.Name, "lo", StringComparison.OrdinalIgnoreCase))
                        names.Add(inf.Name);
                if (names.Count > 0 && MessageBox.Show(this,
                    Utils.T($"Block ALL non-SSH traffic on network interface(s): {string.Join(", ", names)}?",
                            $"Chặn toàn bộ lưu lượng (trừ cổng SSH) trên card mạng: {string.Join(", ", names)}?"),
                    "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                {
                    return;
                }
            }
            CurrentStatus.Config.BlockedInterfaces ??= new List<string>();
            foreach (ListViewItem li in lvIfaces.SelectedItems)
            {
                if (li.Tag is RemoteNetInterfaceInfo inf)
                {
                    if (block && !CurrentStatus.Config.BlockedInterfaces.Contains(inf.Name, StringComparer.OrdinalIgnoreCase))
                        CurrentStatus.Config.BlockedInterfaces.Add(inf.Name);
                    else if (!block)
                        CurrentStatus.Config.BlockedInterfaces.RemoveAll(x => string.Equals(x, inf.Name, StringComparison.OrdinalIgnoreCase));
                }
            }
            await SaveConfigAsync();
        }

        private async Task VpnKillSwitchAsync(bool on)
        {
            if (!RequireAgentForFeature("VPN Kill Switch", "VPN Kill Switch")) return;
            CurrentStatus.Config.BlockedInterfaces ??= new List<string>();
            if (on)
            {
                foreach (var inf in Interfaces)
                {
                    string n = inf.Name.ToLowerInvariant();
                    if (n == "lo" || n.StartsWith("wg") || n.StartsWith("tun") || n.StartsWith("tap") || n.StartsWith("tailscale")) continue;
                    if (!CurrentStatus.Config.BlockedInterfaces.Contains(inf.Name, StringComparer.OrdinalIgnoreCase))
                        CurrentStatus.Config.BlockedInterfaces.Add(inf.Name);
                }
            }
            else CurrentStatus.Config.BlockedInterfaces.Clear();
            await SaveConfigAsync();
        }

        private void ExportJson()
        {
            using var sfd = new SaveFileDialog { Filter = "JSON (*.json)|*.json", FileName = $"linuxfw-rules-{DateTime.Now:yyyyMMdd}.json" };
            if (sfd.ShowDialog(this) == DialogResult.OK)
                System.IO.File.WriteAllText(sfd.FileName, Utils.SerializeJson(CurrentStatus.Config));
        }

        private async Task ImportJsonAsync()
        {
            using var ofd = new OpenFileDialog { Filter = "JSON (*.json)|*.json", CheckFileExists = true };
            if (ofd.ShowDialog(this) != DialogResult.OK) return;
            var imported = Utils.DeserializeJson<LinuxFwServerConfig?>(System.IO.File.ReadAllText(ofd.FileName), null);
            if (imported == null) return;
            CurrentStatus.Config = imported;
            await SaveConfigAsync();
        }

        private static string? PromptSimple(string title, string prompt, string def)
        {
            using var f = new Form { Text = title, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(420, 130) };
            var lbl = new Label { Text = prompt, Location = new Point(12, 12), AutoSize = true };
            var tb = new TextBox { Text = def, Location = new Point(12, 38), Width = 396 };
            var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Location = new Point(236, 80), Size = new Size(80, 28) };
            var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Location = new Point(328, 80), Size = new Size(80, 28) };
            f.AcceptButton = ok; f.CancelButton = cancel; f.Controls.AddRange(new Control[] { lbl, tb, ok, cancel });
            return f.ShowDialog() == DialogResult.OK ? tb.Text : null;
        }
    }
}
