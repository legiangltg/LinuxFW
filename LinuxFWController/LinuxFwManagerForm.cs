using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal static class DockerPortPolicyHelper
    {
        internal static string DescribeDockerPortState(LinuxFwServerConfig cfg, int port, string proto, out bool isBlocked, out bool isAllowed)
        {
            isBlocked = false; isAllowed = false;
            if (cfg.Blocklists.EnableBlocklists && cfg.Blocklists.EnablePortBlocklist && LinuxRuleDiagnostics.MatchesPortSpec(port, cfg.Blocklists.CustomBlockedPorts ?? ""))
            {
                isBlocked = true;
                return "Blocked (Blocklist)";
            }
            bool hasAllow = false, hasBlock = false, lanOnly = false;
            string specificAllow = string.Empty, specificBlock = string.Empty;
            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.Disabled || ex.SubjectKind != "Global" || ex.PolicyKind != "RuleList" || ex.Rules == null) continue;
                foreach (var gr in ex.Rules)
                {
                    if (gr.Disabled || (gr.Direction != "In" && gr.Direction != "InOut")) continue;
                    if (!string.Equals(gr.Protocol, "any", StringComparison.OrdinalIgnoreCase) && !string.Equals(gr.Protocol, "tcpudp", StringComparison.OrdinalIgnoreCase) && !string.Equals(gr.Protocol, proto, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!LinuxRuleDiagnostics.MatchesPortSpec(port, gr.LocalPorts ?? "")) continue;
                    string rem = (gr.RemoteAddresses ?? string.Empty).Trim();
                    bool isWild = string.IsNullOrEmpty(rem) || rem == "*" || string.Equals(rem, "any", StringComparison.OrdinalIgnoreCase);
                    if (string.Equals(gr.Action, "Block", StringComparison.OrdinalIgnoreCase))
                    {
                        if (isWild) hasBlock = true;
                        else specificBlock = string.IsNullOrEmpty(specificBlock) ? rem : $"{specificBlock}, {rem}";
                    }
                    else if (string.Equals(gr.Action, "Allow", StringComparison.OrdinalIgnoreCase))
                    {
                        hasAllow = true;
                        if (string.Equals(rem, "LocalSubnet", StringComparison.OrdinalIgnoreCase)) lanOnly = true;
                        else if (!isWild)
                            specificAllow = string.IsNullOrEmpty(specificAllow) ? rem : $"{specificAllow}, {rem}";
                    }
                }
            }
            string blkSuffix = string.IsNullOrEmpty(specificBlock) ? "" : $" | Block IP: {specificBlock}";
            if (!string.IsNullOrEmpty(specificAllow)) { isAllowed = true; if (!string.IsNullOrEmpty(specificBlock)) isBlocked = true; return (hasBlock ? $"Only IP: {specificAllow}" : $"Allow IP: {specificAllow}") + blkSuffix; }
            if (hasBlock && lanOnly) { isAllowed = true; if (!string.IsNullOrEmpty(specificBlock)) isBlocked = true; return "LAN Only (Block Internet)" + blkSuffix; }
            if (hasBlock) { isBlocked = true; return "Blocked (Rule)"; }
            if (hasAllow) { isAllowed = true; if (!string.IsNullOrEmpty(specificBlock)) isBlocked = true; return "Allowed (Rule)" + blkSuffix; }
            if (!string.IsNullOrEmpty(specificBlock)) { isBlocked = true; return $"Block IP: {specificBlock}"; }
            return cfg.AllowLocalSubnet ? "LAN Only / Net Blocked" : "Blocked by Default (Normal)";
        }

        internal static bool TryNormalizeIpOrCidrList(string raw, out string normalized)
        {
            normalized = string.Empty;
            var list = new List<string>();
            foreach (string tok in (raw ?? string.Empty).Split(new[] { ',', ';', ' ', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = tok.Trim();
                int slash = t.IndexOf('/');
                if (slash > 0)
                {
                    if (!System.Net.IPAddress.TryParse(t.Substring(0, slash), out _) || !int.TryParse(t.Substring(slash + 1), out int bits) || bits < 0 || bits > 128)
                        return false;
                    list.Add(t);
                }
                else
                {
                    if (!System.Net.IPAddress.TryParse(t, out _))
                        return false;
                    list.Add(t);
                }
            }
            normalized = string.Join(",", list.Distinct(StringComparer.OrdinalIgnoreCase));
            return list.Count > 0;
        }

        internal static void ApplyDockerPortPolicyToConfig(LinuxFwServerConfig cfg, DockerPortBinding d, string policy, string nativeBackend, string? specificIps = null)
        {
            string pStr = d.HostPort.ToString();
            bool preserveExisting = policy == "AddAllowIps" || policy == "BlockIps";
            if (!preserveExisting)
            {
                foreach (var ex in cfg.AppExceptions)
                {
                    if (ex.SubjectKind == "Global" && ex.PolicyKind == "RuleList" && ex.Rules != null)
                        ex.Rules.RemoveAll(r => (r.Direction == "In" || r.Direction == "InOut") && string.Equals((r.LocalPorts ?? "").Trim(), pStr, StringComparison.Ordinal));
                }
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
                    LocalPorts = pStr, RemoteAddresses = "*", NativeBackend = nativeBackend, Name = $"Docker: {d.ContainerName}"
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
                    LocalPorts = pStr, RemoteAddresses = "*", NativeBackend = nativeBackend, Name = $"Docker NetBlock: {d.ContainerName}"
                });
            }
            else if (policy == "SpecificIps" && !string.IsNullOrWhiteSpace(specificIps))
            {
                PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                {
                    Action = "Allow", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                    LocalPorts = pStr, RemoteAddresses = specificIps!.Trim(), NativeBackend = nativeBackend, Name = $"Docker IP Allow: {d.ContainerName}"
                });
                PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                {
                    Action = "Block", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                    LocalPorts = pStr, RemoteAddresses = "*", NativeBackend = nativeBackend, Name = $"Docker Others Block: {d.ContainerName}"
                });
            }
            else if (policy == "AddAllowIps" && !string.IsNullOrWhiteSpace(specificIps))
            {
                PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                {
                    Action = "Allow", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                    LocalPorts = pStr, RemoteAddresses = specificIps!.Trim(), NativeBackend = nativeBackend, Name = $"Docker IP Allow: {d.ContainerName}"
                });
            }
            else if (policy == "BlockIps" && !string.IsNullOrWhiteSpace(specificIps))
            {
                PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                {
                    Action = "Block", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                    LocalPorts = pStr, RemoteAddresses = specificIps!.Trim(), NativeBackend = nativeBackend, Name = $"Docker IP Block: {d.ContainerName}"
                });
            }
            else if (policy == "Block")
            {
                PortRuleHelper.ApplyEdit(cfg, null, new PortRuleEditModel
                {
                    Action = "Block", SubjectKind = "Global", Target = "*", Direction = "In", Protocol = d.Protocol,
                    LocalPorts = pStr, RemoteAddresses = "*", NativeBackend = nativeBackend, Name = $"Docker Block: {d.ContainerName}"
                });
            }
        }
    }

    internal sealed class LinuxFwManagerForm : Form
    {
        internal const int TabApps = 0, TabPorts = 1, TabIpInternet = 2, TabLan = 3, TabDomains = 4, TabDocker = 5, TabInterfaces = 6, TabKernel = 7;

        private readonly MainForm HostCtrl;
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly TextBox txtSearch;
        private readonly ComboBox cmbDirFilter;
        private readonly Label lblStatus;
        private readonly TabControl tabs;
        private readonly TabPage tpApps, tpPorts, tpIps, tpLan, tpDom, tpDocker, tpIf, tpSys;
        private readonly ListView lvApps, lvPorts, lvIps, lvLan, lvDomains, lvDocker, lvIfaces, lvKernel;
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

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == Keys.Escape && txtSearch.Focused && txtSearch.TextLength > 0)
            {
                txtSearch.Clear();
                return true;
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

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
            this.MinimumSize = new Size(940, 500);
            this.KeyPreview = true;
            this.FormClosing += (_, _) => ClosingStarted = true;
            this.KeyDown += async (_, e) =>
            {
                if (e.KeyCode == Keys.F5) { e.Handled = true; await ReloadAsync(); }
                else if (e.Control && e.KeyCode == Keys.F) { e.Handled = true; txtSearch.Focus(); txtSearch.SelectAll(); }
                else if (e.KeyCode == Keys.Delete)
                {
                    if (lvApps.Focused && lvApps.SelectedItems.Count > 0) { e.Handled = true; await DeleteSelectedAppsAsync(); }
                    else if (lvPorts.Focused && lvPorts.SelectedItems.Count > 0) { e.Handled = true; await RemoveBlockedPortAsync(); }
                    else if (lvIps.Focused && lvIps.SelectedItems.Count > 0) { e.Handled = true; await DeleteSelectedIpsAsync(lvIps); }
                    else if (lvLan.Focused && lvLan.SelectedItems.Count > 0) { e.Handled = true; await DeleteSelectedIpsAsync(lvLan); }
                    else if (lvDomains.Focused && lvDomains.SelectedIndices.Count > 0) { e.Handled = true; await RemoveSelectedDomainsAsync(); }
                }
            };

            Controls.Add(new Label { Text = Utils.T("Filter:", "Tìm:"), Location = new Point(12, 14), AutoSize = true });
            txtSearch = new TextBox { Location = new Point(54, 10), Width = 248 };
            Utils.SetPlaceholder(txtSearch, Utils.T("Filter by app, port, IP, container, ipv4/ipv6...", "Lọc theo tên app, cổng, IP, container, ipv4/ipv6..."));
            txtSearch.TextChanged += (_, _) => RenderAll();
            var btnClearSearch = new Button { Text = "×", Location = new Point(306, 9), Size = new Size(28, 24) };
            btnClearSearch.Click += (_, _) => { txtSearch.Clear(); txtSearch.Focus(); };
            Controls.Add(btnClearSearch);

            Controls.Add(new Label { Text = Utils.T("Direction:", "Chiều:"), Location = new Point(344, 14), AutoSize = true });
            cmbDirFilter = new ComboBox { Location = new Point(400, 10), Width = 178, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDirFilter.Items.AddRange(new object[]
            {
                Utils.T("All (IN && OUT)", "Tất cả (Vào && Ra)"),
                Utils.T("⬇ Inbound Only (IN)", "⬇ Chỉ Chiều Vào (IN)"),
                Utils.T("⬆ Outbound Only (OUT)", "⬆ Chỉ Chiều Ra (OUT)")
            });
            cmbDirFilter.SelectedIndex = 0;
            cmbDirFilter.SelectedIndexChanged += (_, _) => RenderAll();

            lblStatus = new Label { Location = new Point(588, 14), Size = new Size(480, 18), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, AutoEllipsis = true };

            tabs = new TabControl { Location = new Point(12, 40), Size = new Size(1056, 502), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };

            // Tab 1: Applications & Services
            tpApps = new TabPage(Utils.T("Applications & Services", "Ứng dụng & Dịch vụ"));
            lvApps = MakeLv();
            lvApps.Columns.Add(Utils.T("Target (App / Service)", "Ứng dụng / Dịch vụ"), 255);
            lvApps.Columns.Add(Utils.T("Type", "Loại"), 85);
            lvApps.Columns.Add(Utils.T("Policy", "Chính sách"), 145);
            lvApps.Columns.Add(Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"), 195);
            lvApps.Columns.Add(Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"), 195);
            lvApps.Columns.Add(Utils.T("Comment", "Ghi chú"), 165);
            lvApps.DoubleClick += AsyncAct(EditSelectedAppAsync);
            var ctxApps = new ContextMenuStrip();
            ctxApps.Items.Add(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(EditSelectedAppAsync));
            ctxApps.Items.Add(new ToolStripSeparator());
            ctxApps.Items.Add(Utils.T("⬇ Allow Inbound (IN)", "⬇ Mở Chiều Vào (IN)"), AppIcons.AddBitmap, AsyncAct(() => SetSelectedAppDirectionRuleAsync("In", "Allow")));
            ctxApps.Items.Add(Utils.T("⬇ Block Inbound (IN)", "⬇ Chặn Chiều Vào (IN)"), AppIcons.RemoveBitmap, AsyncAct(() => SetSelectedAppDirectionRuleAsync("In", "Block")));
            ctxApps.Items.Add(Utils.T("⬆ Allow Outbound (OUT)", "⬆ Mở Chiều Ra (OUT)"), AppIcons.AddBitmap, AsyncAct(() => SetSelectedAppDirectionRuleAsync("Out", "Allow")));
            ctxApps.Items.Add(Utils.T("⬆ Block Outbound (OUT)", "⬆ Chặn Chiều Ra (OUT)"), AppIcons.RemoveBitmap, AsyncAct(() => SetSelectedAppDirectionRuleAsync("Out", "Block")));
            ctxApps.Items.Add(Utils.T("Hard Block (IN+OUT)", "Chặn cứng (Vào+Ra)"), AppIcons.RemoveBitmap, AsyncAct(() => SetSelectedAppPolicyAsync("HardBlock")));
            ctxApps.Items.Add(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), null, AsyncAct(ToggleSelectedAppAsync));
            ctxApps.Items.Add(new ToolStripSeparator());
            ctxApps.Items.Add(Utils.T("Copy Target / Path", "Sao chép Đường dẫn / Tên App"), null, (_, _) => { if (lvApps.SelectedItems.Count == 1) Clipboard.SetText(lvApps.SelectedItems[0].Text); });
            ctxApps.Items.Add(Utils.T("Delete Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, AsyncAct(DeleteSelectedAppsAsync));
            ctxApps.Opening += (_, e) => { if (lvApps.SelectedItems.Count == 0) e.Cancel = true; };
            lvApps.ContextMenuStrip = ctxApps;
            tpApps.Controls.Add(BuildTab(lvApps, new[]
            {
                MakeBtn(Utils.T("Add App / Service...", "Thêm App / Dịch vụ..."), AppIcons.AddBitmap, AsyncAct(AddAppAsync)),
                MakeBtn(Utils.T("Edit...", "Sửa..."), AppIcons.EditBitmap, AsyncAct(EditSelectedAppAsync)),
                MakeDropBtn(Utils.T("Quick Actions ▾", "Thao tác nhanh ▾"), null, ctxApps),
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
            ctxPorts.Items.Add(Utils.T("Set Direction: ⬇ Inbound (IN)", "Đặt chiều: ⬇ Chiều Vào (IN)"), null, AsyncAct(() => SetSelectedPortDirectionAsync("In")));
            ctxPorts.Items.Add(Utils.T("Set Direction: ⬆ Outbound (OUT)", "Đặt chiều: ⬆ Chiều Ra (OUT)"), null, AsyncAct(() => SetSelectedPortDirectionAsync("Out")));
            ctxPorts.Items.Add(Utils.T("Set Direction: ⇅ Both (IN & OUT)", "Đặt chiều: ⇅ Cả 2 chiều (IN & OUT)"), null, AsyncAct(() => SetSelectedPortDirectionAsync("InOut")));
            ctxPorts.Items.Add(new ToolStripSeparator());
            ctxPorts.Items.Add(Utils.T("Delete Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, AsyncAct(RemoveBlockedPortAsync));
            lvPorts.ContextMenuStrip = ctxPorts;
            var ctxAddPort = new ContextMenuStrip();
            ctxAddPort.Items.Add(Utils.T("⬇ Allow Port (IN)...", "⬇ Mở Cổng Vào (IN)..."), AppIcons.AddBitmap, AsyncAct(() => AddGlobalPortRuleAsync("Allow", "In")));
            ctxAddPort.Items.Add(Utils.T("⬇ Block Port (IN)...", "⬇ Chặn Cổng Vào (IN)..."), AppIcons.RemoveBitmap, AsyncAct(() => AddGlobalPortRuleAsync("Block", "In")));
            ctxAddPort.Items.Add(Utils.T("⬆ Allow Port (OUT)...", "⬆ Mở Cổng Ra (OUT)..."), AppIcons.AddBitmap, AsyncAct(() => AddGlobalPortRuleAsync("Allow", "Out")));
            ctxAddPort.Items.Add(Utils.T("⬆ Block Port (OUT)...", "⬆ Chặn Cổng Ra (OUT)..."), AppIcons.RemoveBitmap, AsyncAct(() => AddGlobalPortRuleAsync("Block", "Out")));
            tpPorts.Controls.Add(BuildTab(lvPorts, new[]
            {
                MakeDropBtn(Utils.T("Add Port Rule ▾", "Thêm Cổng ▾"), AppIcons.AddBitmap, ctxAddPort),
                MakeBtn(Utils.T("Edit...", "Sửa..."), AppIcons.EditBitmap, AsyncAct(EditSelectedPortRuleAsync)),
                MakeBtn(Utils.T("Toggle Allow/Block", "Đổi Mở/Chặn"), null, AsyncAct(TogglePortRuleActionAsync)),
                MakeBtn(Utils.T("On / Off", "Bật / Tắt"), null, AsyncAct(TogglePortRuleEnabledAsync)),
                MakeBtn(Utils.T("Delete", "Xóa"), AppIcons.RemoveBitmap, AsyncAct(RemoveBlockedPortAsync)),
                MakeBtn(Utils.T("Import UFW / FWD", "Nhập từ UFW / FWD"), AppIcons.RefreshBitmap, AsyncAct(ImportNativeAsync))
            }));

            // Tab 3: IP Internet (Public / GeoIP — strictly separate from LAN)
            tpIps = new TabPage(Utils.T("IP Internet (WAN / GeoIP)", "IP Internet (Public / GeoIP)"));
            lvIps = MakeLv(c => c == 0 ? SortColumnKind.IpAddress : SortColumnKind.Text);
            lvIps.Columns.Add(Utils.T("Public IP / CIDR", "IP Internet / Dải mạng"), 200);
            lvIps.Columns.Add(Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"), 145);
            lvIps.Columns.Add(Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"), 145);
            lvIps.Columns.Add(Utils.T("Proto & Ports", "Giao thức & Cổng"), 175);
            lvIps.Columns.Add(Utils.T("Note", "Ghi chú"), 290);
            lvIps.DoubleClick += AsyncAct(() => EditSelectedIpRuleAsync(lvIps));
            var ctxIps = new ContextMenuStrip();
            ctxIps.Items.Add(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(() => EditSelectedIpRuleAsync(lvIps)));
            ctxIps.Items.Add(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), null, AsyncAct(() => ToggleIpRuleEnabledAsync(lvIps)));
            ctxIps.Items.Add(new ToolStripSeparator());
            ctxIps.Items.Add(Utils.T("Delete Selected", "Xóa quy tắc chọn"), AppIcons.RemoveBitmap, AsyncAct(() => DeleteSelectedIpsAsync(lvIps)));
            lvIps.ContextMenuStrip = ctxIps;
            var ctxAddIp = new ContextMenuStrip();
            ctxAddIp.Items.Add(Utils.T("⬇ Block Internet IP (IN)...", "⬇ Chặn IP Internet Vào (IN)..."), AppIcons.RemoveBitmap, AsyncAct(() => AddLanRuleAsync("Block", "Default", string.Empty)));
            ctxAddIp.Items.Add(Utils.T("⬇ Allow Internet IP (IN)...", "⬇ Mở IP Internet Vào (IN)..."), AppIcons.AddBitmap, AsyncAct(() => AddLanRuleAsync("Allow", "Default", string.Empty)));
            ctxAddIp.Items.Add(Utils.T("⬆ Block Internet IP (OUT)...", "⬆ Chặn IP Internet Ra (OUT)..."), AppIcons.RemoveBitmap, AsyncAct(() => AddLanRuleAsync("Default", "Block", string.Empty)));
            ctxAddIp.Items.Add(Utils.T("⬆ Allow Internet IP (OUT)...", "⬆ Mở IP Internet Ra (OUT)..."), AppIcons.AddBitmap, AsyncAct(() => AddLanRuleAsync("Default", "Allow", string.Empty)));
            ctxAddIp.Items.Add(new ToolStripSeparator());
            ctxAddIp.Items.Add(Utils.T("Country GeoIP...", "Quốc gia (GeoIP)..."), AppIcons.InfoBitmap, AsyncAct(AddGeoIpCountryAsync));
            tpIps.Controls.Add(BuildTab(lvIps, new[]
            {
                MakeDropBtn(Utils.T("Add Internet IP / GeoIP ▾", "Thêm IP Internet / GeoIP ▾"), AppIcons.AddBitmap, ctxAddIp),
                MakeBtn(Utils.T("Edit...", "Sửa..."), AppIcons.EditBitmap, AsyncAct(() => EditSelectedIpRuleAsync(lvIps))),
                MakeBtn(Utils.T("On / Off", "Bật / Tắt"), null, AsyncAct(() => ToggleIpRuleEnabledAsync(lvIps))),
                MakeBtn(Utils.T("Delete", "Xóa"), AppIcons.RemoveBitmap, AsyncAct(() => DeleteSelectedIpsAsync(lvIps)))
            }));

            // Tab 4: LAN Network (Local Subnets, LocalSubnet Rules, Devices & Presets)
            tpLan = new TabPage(Utils.T("LAN Network", "Mạng LAN"));
            lvLan = MakeLv(c => c == 0 ? SortColumnKind.IpAddress : SortColumnKind.Text);
            lvLan.Columns.Add(Utils.T("LAN IP / Subnet", "IP / Dải mạng LAN"), 210);
            lvLan.Columns.Add(Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"), 145);
            lvLan.Columns.Add(Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"), 145);
            lvLan.Columns.Add(Utils.T("Proto & Ports", "Giao thức & Cổng"), 170);
            lvLan.Columns.Add(Utils.T("Note", "Ghi chú"), 290);
            lvLan.DoubleClick += AsyncAct(() => EditSelectedIpRuleAsync(lvLan));
            var ctxLan = new ContextMenuStrip();
            ctxLan.Items.Add(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(() => EditSelectedIpRuleAsync(lvLan)));
            ctxLan.Items.Add(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), null, AsyncAct(() => ToggleIpRuleEnabledAsync(lvLan)));
            ctxLan.Items.Add(new ToolStripSeparator());
            ctxLan.Items.Add(Utils.T("Delete Selected", "Xóa quy tắc chọn"), AppIcons.RemoveBitmap, AsyncAct(() => DeleteSelectedIpsAsync(lvLan)));
            lvLan.ContextMenuStrip = ctxLan;
            var ctxAddLan = new ContextMenuStrip();
            ctxAddLan.Items.Add(Utils.T("⇅ Allow LAN Subnet (IN & OUT)...", "⇅ Mở dải LAN (Vào & Ra)..."), AppIcons.AddBitmap, AsyncAct(() => AddLanRuleAsync("Allow", "Allow", "LocalSubnet")));
            ctxAddLan.Items.Add(Utils.T("⬇ Allow LAN IP (IN)...", "⬇ Mở IP LAN Vào (IN)..."), AppIcons.AddBitmap, AsyncAct(() => AddLanRuleAsync("Allow", "Default", "LocalSubnet")));
            ctxAddLan.Items.Add(Utils.T("⬆ Allow LAN IP (OUT)...", "⬆ Mở IP LAN Ra (OUT)..."), AppIcons.AddBitmap, AsyncAct(() => AddLanRuleAsync("Default", "Allow", "LocalSubnet")));
            ctxAddLan.Items.Add(Utils.T("Block LAN IP (IN & OUT)...", "Chặn IP LAN (Vào & Ra)..."), AppIcons.RemoveBitmap, AsyncAct(() => AddLanRuleAsync("Block", "Block", "192.168.1.0/24")));
            tpLan.Controls.Add(BuildTab(lvLan, new[]
            {
                MakeDropBtn(Utils.T("Add LAN Rule ▾", "Thêm quy tắc LAN ▾"), AppIcons.AddBitmap, ctxAddLan),
                MakeBtn(Utils.T("Edit...", "Sửa..."), AppIcons.EditBitmap, AsyncAct(() => EditSelectedIpRuleAsync(lvLan))),
                MakeBtn(Utils.T("On / Off", "Bật / Tắt"), null, AsyncAct(() => ToggleIpRuleEnabledAsync(lvLan))),
                MakeBtn(Utils.T("Auto-Allow LAN", "Bật/Tắt Tự mở LAN"), null, AsyncAct(async () => { if (!RequireAgentForFeature("Tự mở mạng LAN", "LAN Auto-Allow")) return; var zp = ZonePolicyHelper.Resolve(CurrentStatus.Config); bool curOpen = zp.InboundLan == ZonePolicyHelper.AllowAll && zp.OutboundLan == ZonePolicyHelper.AllowAll; ZonePolicyHelper.SetBothLanPolicies(CurrentStatus.Config, !curOpen); await SaveConfigAsync(); })),
                MakeBtn(Utils.T("Scan LAN Devices & Presets...", "Thiết bị LAN, Subnet & Ngoại lệ..."), AppIcons.InfoBitmap, AsyncAct(async () => { HostCtrl.ShowLanManager(this); await ReloadAsync(); })),
                MakeBtn(Utils.T("Delete", "Xóa"), AppIcons.RemoveBitmap, AsyncAct(() => DeleteSelectedIpsAsync(lvLan)))
            }));

            // Tab 4: Domains (Outbound DNS)
            tpDom = new TabPage(Utils.T("Domains (⬆ Outbound DNS)", "Tên miền (⬆ Chiều Ra DNS)"));
            lblDomainStats = new Label { Text = "", Dock = DockStyle.Top, Height = 24, Padding = new Padding(8, 5, 8, 2), AutoEllipsis = true };
            lvDomains = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true, VirtualMode = true };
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
            ctxDom.Items.Add(Utils.T("Sync URL Feeds Now", "Cập nhật URL Feeds ngay"), AppIcons.RefreshBitmap, AsyncAct(SyncDomainUrlFeedsAsync));
            lvDomains.ContextMenuStrip = ctxDom;

            var domPanel = new Panel { Dock = DockStyle.Fill };
            var domBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(4), WrapContents = true };
            domBar.Controls.AddRange(new Control[]
            {
                MakeBtn(Utils.T("Block Domain (Out)...", "Chặn tên miền (Chiều Ra)..."), AppIcons.RemoveBitmap, AsyncAct(AddBlockedDomainAsync)),
                MakeBtn(Utils.T("Unblock Selected", "Bỏ chặn tên miền chọn"), AppIcons.AddBitmap, AsyncAct(RemoveSelectedDomainsAsync)),
                MakeBtn(Utils.T("On/Off Hosts Blocklist", "Bật/Tắt Hosts Blocklist"), null, AsyncAct(ToggleHostsBlocklistAsync)),
                MakeBtn(Utils.T("Sync URL Feeds Now", "Cập nhật URL Feeds ngay"), AppIcons.RefreshBitmap, AsyncAct(SyncDomainUrlFeedsAsync))
            });
            domPanel.Controls.AddRange(new Control[] { lvDomains, lblDomainStats, domBar });
            tpDom.Controls.Add(domPanel);

            // Tab 5: Docker Containers
            tpDocker = new TabPage(Utils.T("Docker & Containers", "Docker & Container"));
            lvDocker = MakeLv(c => c == 4 ? SortColumnKind.Numeric : SortColumnKind.Text);
            lvDocker.Columns.Add(Utils.T("Container", "Container"), 145);
            lvDocker.Columns.Add(Utils.T("Image", "Image"), 145);
            lvDocker.Columns.Add(Utils.T("Bridge / Container IP", "Mạng / IP Container"), 170);
            lvDocker.Columns.Add(Utils.T("Container Status", "Trạng thái Container"), 125);
            lvDocker.Columns.Add(Utils.T("Host -> Container (⬇ IN)", "Cổng Host -> Container (⬇ Vào)"), 205);
            lvDocker.Columns.Add(Utils.T("Proto", "Giao thức"), 95);
            lvDocker.Columns.Add(Utils.T("Firewall Policy (⬇IN / ⬆OUT)", "Chính sách (⬇Vào / ⬆Ra)"), 200);
            var ctxDoc = new ContextMenuStrip();
            ctxDoc.Items.Add(Utils.T("Allow Host Port (Anywhere)", "Mở Cổng Host (Tất cả IP)"), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("AllowAll")));
            ctxDoc.Items.Add(Utils.T("Allow LAN Only (Block Internet)", "Cổng Host: Chỉ cho LAN (Chặn Internet)"), null, AsyncAct(() => ApplyDockerPortPolicyAsync("LanOnly")));
            ctxDoc.Items.Add(Utils.T("Allow Specific IP(s) Only (Block Others)...", "Cổng Host: Chỉ cho phép IP / nhiều IP (chặn IP khác)..."), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("SpecificIps")));
            ctxDoc.Items.Add(Utils.T("Allow Additional IP / Multiple IPs...", "Cổng Host: Cho phép thêm IP / nhiều IP..."), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("AddAllowIps")));
            ctxDoc.Items.Add(Utils.T("Block Specific IP / Multiple IPs...", "Cổng Host: Chặn IP / nhiều IP..."), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("BlockIps")));
            ctxDoc.Items.Add(Utils.T("Block Host Port (All IPs)", "Chặn toàn bộ Cổng Host"), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("Block")));
            ctxDoc.Items.Add(new ToolStripSeparator());
            ctxDoc.Items.Add(Utils.T("Container: Allow LAN Only (Block Internet)", "Container: Chỉ cho LAN (Chặn Internet)"), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockInternet")));
            ctxDoc.Items.Add(Utils.T("Container: Allow IP / Multiple IPs...", "Container: Cho phép IP / nhiều IP..."), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("AllowContainerIps")));
            ctxDoc.Items.Add(Utils.T("Container: Block IP / Multiple IPs...", "Container: Chặn IP / nhiều IP..."), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockContainerIps")));
            ctxDoc.Items.Add(Utils.T("Container Isolate: Block All Traffic", "Cô lập Container: Chặn toàn bộ (BlockAll)"), AppIcons.ShieldRedBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockAll")));
            ctxDoc.Items.Add(Utils.T("Container: Allow All / Clear Rule", "Container: Mở lại tất cả / Xóa luật"), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("Clear")));
            lvDocker.ContextMenuStrip = ctxDoc;
            var ctxDocHost = new ContextMenuStrip();
            ctxDocHost.Items.Add(Utils.T("Allow Host Port (All IPs)", "Mở Cổng Host (Tất cả IP)"), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("AllowAll")));
            ctxDocHost.Items.Add(Utils.T("Allow LAN Only (Block Internet)", "Chỉ cho LAN (Chặn Internet)"), null, AsyncAct(() => ApplyDockerPortPolicyAsync("LanOnly")));
            ctxDocHost.Items.Add(Utils.T("Allow Specific IP(s) Only...", "Chỉ cho phép IP / nhiều IP..."), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("SpecificIps")));
            ctxDocHost.Items.Add(Utils.T("Allow Additional IP / Multiple IPs...", "Cho phép thêm IP / nhiều IP..."), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("AddAllowIps")));
            ctxDocHost.Items.Add(Utils.T("Block IP / Multiple IPs...", "Chặn IP / nhiều IP..."), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("BlockIps")));
            ctxDocHost.Items.Add(Utils.T("Block Host Port (All)", "Chặn toàn bộ Cổng Host"), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerPortPolicyAsync("Block")));
            var ctxDocOut = new ContextMenuStrip();
            ctxDocOut.Items.Add(Utils.T("LAN Only (Block Internet)", "Chỉ cho LAN (Chặn Internet)"), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockInternet")));
            ctxDocOut.Items.Add(Utils.T("Allow IP / Multiple IPs for Container...", "Cho phép IP / nhiều IP (Container)..."), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("AllowContainerIps")));
            ctxDocOut.Items.Add(Utils.T("Block IP / Multiple IPs for Container...", "Chặn IP / nhiều IP (Container)..."), AppIcons.RemoveBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockContainerIps")));
            ctxDocOut.Items.Add(Utils.T("Isolate Container (BlockAll)", "Cô lập Container (BlockAll)"), AppIcons.ShieldRedBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("BlockAll")));
            ctxDocOut.Items.Add(Utils.T("Clear Container Rule (Allow All)", "Mở lại Container / Xóa luật"), AppIcons.AddBitmap, AsyncAct(() => ApplyDockerContainerPolicyAsync("Clear")));
            tpDocker.Controls.Add(BuildTab(lvDocker, new[]
            {
                MakeDropBtn(Utils.T("Host Port Policy ▾", "Cổng Host (⬇ Vào) ▾"), AppIcons.EditBitmap, ctxDocHost),
                MakeDropBtn(Utils.T("Container & Bridge ▾", "Container & Bridge ▾"), AppIcons.EditBitmap, ctxDocOut),
                MakeBtn(Utils.T("Bridge CIDR...", "Luật Subnet Bridge..."), null, AsyncAct(AddDockerBridgeRuleAsync)),
                MakeBtn(Utils.T("Docker Default Policy...", "Mặc định Docker ra Net..."), null, AsyncAct(CycleDockerDefaultPolicyAsync)),
                MakeBtn(Utils.T("Refresh", "Làm mới"), AppIcons.RefreshBitmap, AsyncAct(ReloadAsync))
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
            var ctxSysSec = new ContextMenuStrip();
            ctxSysSec.Items.Add(Utils.T("ICMP Ping Policy...", "Chế độ Ping (ICMP)..."), null, AsyncAct(CycleIcmpPingModeAsync));
            ctxSysSec.Items.Add(Utils.T("Toggle Port Scan Protection", "Bật/Tắt chống quét cổng"), null, AsyncAct(async () => { if (!RequireAgentForFeature("Chống quét cổng", "Port Scan Protection")) return; CurrentStatus.Config.EnablePortScanProtect = !CurrentStatus.Config.EnablePortScanProtect; await SaveConfigAsync(); }));
            ctxSysSec.Items.Add(Utils.T("Toggle Exe SHA-256 Hash Guard", "Bật/Tắt Hash Guard (SHA-256)"), null, AsyncAct(async () => { if (!RequireAgentForFeature("Hash Guard (SHA-256)", "Executable Hash Guard")) return; CurrentStatus.Config.EnableExeHashGuard = !CurrentStatus.Config.EnableExeHashGuard; await SaveConfigAsync(); }));
            ctxSysSec.Items.Add(Utils.T("Toggle Raw Socket Block", "Bật/Tắt chặn Raw Socket"), null, AsyncAct(async () => { if (!RequireAgentForFeature("Chặn Raw Socket", "Raw Socket Block")) return; CurrentStatus.Config.EnableRawSocketBlock = !CurrentStatus.Config.EnableRawSocketBlock; await SaveConfigAsync(); }));
            ctxSysSec.Items.Add(new ToolStripSeparator());
            ctxSysSec.Items.Add(Utils.T("Set Protected SSH Port...", "Đổi cổng bảo vệ SSH..."), null, AsyncAct(ChangeProtectedSshPortAsync));
            ctxSysSec.Items.Add(Utils.T("Toggle Blocklists", "Bật/Tắt Blocklists"), null, AsyncAct(async () => { CurrentStatus.Config.Blocklists.EnableBlocklists = !CurrentStatus.Config.Blocklists.EnableBlocklists; await SaveBlocklistAndHostsAsync(); }));
            tpSys.Controls.Add(BuildTab(lvSys: lvKernel, new[]
            {
                MakeDropBtn(Utils.T("Security Flags ▾", "Chính sách & Bảo mật ▾"), AppIcons.EditBitmap, ctxSysSec),
                MakeBtn(Utils.T("Auto-Ban && Webhook...", "Auto-Ban && Webhook..."), AppIcons.InfoBitmap, AsyncAct(EditSecurityAutomationAsync)),
                MakeBtn(Utils.T("Startup Ports Wizard...", "Wizard mở cổng mặc định..."), null, AsyncAct(async () => { if (await HostCtrl.RunStartupWizardAsync(this, CurrentStatus)) await ReloadAsync(); })),
                MakeBtn(Utils.T("Default Ports Guide...", "Ghi chú cổng mặc định..."), AppIcons.InfoBitmap, (_, _) => ShowDefaultPortsGuide(this, Config, CurrentStatus.Config.ProtectedSshPort))
            }));

            tabs.TabPages.AddRange(new[] { tpApps, tpPorts, tpIps, tpLan, tpDom, tpDocker, tpIf, tpSys });
            if (initialTab >= 0 && initialTab < tabs.TabPages.Count) tabs.SelectedIndex = initialTab;

            var pnlLegend = Utils.CreateLegendStrip(
                IsDark,
                (Utils.GetBlockedRowBackColor(IsDark), Utils.T("Red: Blocked", "Đỏ: Đang chặn")),
                (IsDark ? Color.FromArgb(30, 30, 30) : SystemColors.Window, Utils.T("No color: Whitelist / Allowed", "Không màu: Cho phép / Whitelist")),
                (Utils.GetDisabledRowBackColor(IsDark), Utils.T("Gray: Disabled", "Xám: Đang tắt")));
            pnlLegend.Location = new Point(12, 548);
            pnlLegend.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;

            var tlpBottom = new TableLayoutPanel
            {
                Location = new Point(12, 578),
                Size = new Size(1056, 38),
                Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                ColumnCount = 2,
                RowCount = 1,
                BackColor = Color.Transparent
            };
            tlpBottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58f));
            tlpBottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42f));
            tlpBottom.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            var flpBottomLeft = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, Margin = new Padding(0), Padding = new Padding(0, 3, 0, 0) };
            var btnDiag = new Button { Text = Utils.T("Diagnostics & nftables...", "Giả lập Rule & nftables..."), AutoSize = true, MinimumSize = new Size(150, 30), Height = 30, Margin = new Padding(0, 0, 6, 0) };
            btnDiag.Click += (_, _) => { using var d = new DiagnosticsForm(Config, Ssh); d.ShowDialog(this); };
            var btnSnapSync = new Button { Text = Utils.T("Snapshots & Multi-Sync...", "Snapshots & Đồng bộ..."), AutoSize = true, MinimumSize = new Size(150, 30), Height = 30, Margin = new Padding(0) };
            btnSnapSync.Click += AsyncAct(async () =>
            {
                using var d = new SnapshotsAndSyncForm(CurrentStatus.Config, Config, Ssh);
                d.ShowDialog(this);
                if (d.RolledBack && !IsClosingOrDisposed) await ReloadAsync();
            });
            flpBottomLeft.Controls.AddRange(new Control[] { btnDiag, btnSnapSync });

            var flpBottomRight = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft, WrapContents = false, Margin = new Padding(0), Padding = new Padding(0, 3, 0, 0) };
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Size = new Size(86, 30), Margin = new Padding(0) };
            this.CancelButton = btnClose;
            var btnRefresh = new Button { Text = Utils.T("Refresh", "Làm mới"), Size = new Size(88, 30), Margin = new Padding(0, 0, 6, 0) };
            btnRefresh.Click += AsyncAct(ReloadAsync);
            var btnImport = new Button { Text = Utils.T("Import JSON...", "Nhập JSON..."), Size = new Size(96, 30), Margin = new Padding(0, 0, 6, 0) };
            btnImport.Click += AsyncAct(ImportJsonAsync);
            var btnExport = new Button { Text = Utils.T("Export JSON...", "Xuất JSON..."), Size = new Size(96, 30), Margin = new Padding(0, 0, 6, 0) };
            btnExport.Click += (_, _) => ExportJson();
            flpBottomRight.Controls.AddRange(new Control[] { btnClose, btnRefresh, btnImport, btnExport });

            tlpBottom.Controls.Add(flpBottomLeft, 0, 0);
            tlpBottom.Controls.Add(flpBottomRight, 1, 0);

            Controls.AddRange(new Control[] { txtSearch, lblStatus, tabs, pnlLegend, tlpBottom });
            Utils.ApplyTheme(this, cfg, lvApps, lvPorts, lvIps, lvLan, lvDomains, lvDocker, lvIfaces, lvKernel);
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
        private static Button MakeDropBtn(string text, Image? img, ContextMenuStrip menu)
        {
            return MakeBtn(text, img, (s, _) => { if (s is Button btn) menu.Show(btn, new Point(0, btn.Height)); });
        }
        private static Panel BuildTab(ListView lvSys, Button[] btns)
        {
            var p = new Panel { Dock = DockStyle.Fill };
            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(4), WrapContents = true };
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
                    lblStatus.Text = Utils.T(
                        $"{CurrentStatus.OSPrettyName} | No linuxfw (Native: {nativeTag} | {(CurrentStatus.Mode == "Normal" ? "ACTIVE" : "INACTIVE")}) | {ruleCount} Rule(s)",
                        $"{CurrentStatus.OSPrettyName} | Chưa cài linuxfw (Gốc: {nativeTag} | {(CurrentStatus.Mode == "Normal" ? "ĐANG BẬT" : "ĐANG TẮT")}) | {ruleCount} quy tắc");
                }
                else
                {
                    lblStatus.Text = Utils.T(
                        $"{CurrentStatus.OSPrettyName} | SELinux/AA: {CurrentStatus.SELinuxMode} | Native: {nativeTag} | Mode: {CurrentStatus.Mode} | {CurrentStatus.AppExceptionsCount} App Rules",
                        $"{CurrentStatus.OSPrettyName} | SELinux/AA: {CurrentStatus.SELinuxMode} | Gốc: {nativeTag} | Chế độ: {CurrentStatus.Mode} | {CurrentStatus.AppExceptionsCount} luật App");
                }
                RenderAll();
            }
            catch (ObjectDisposedException) { }
            catch (Exception ex) { if (!IsClosingOrDisposed) lblStatus.Text = ex.Message; }
        }

        private bool MatchesDirFilter(bool affectsIn, bool affectsOut)
        {
            return cmbDirFilter.SelectedIndex switch
            {
                1 => affectsIn,
                2 => affectsOut,
                _ => true
            };
        }

        private static string FormatDirBadge(string? dir) => dir switch
        {
            "In" => "⬇ IN",
            "Out" => "⬆ OUT",
            _ => "⇅ IN+OUT"
        };

        private static (string InDesc, string OutDesc, bool AffectsIn, bool AffectsOut) DescribeAppDirections(AppException ex)
        {
            switch (ex.PolicyKind)
            {
                case "HardBlock":
                    return (Utils.T("Block All", "Chặn toàn bộ"), Utils.T("Block All", "Chặn toàn bộ"), true, true);
                case "NoRestrictions":
                case "UnrestrictedTcpUdp":
                    return (Utils.T("Allow TCP/UDP", "Mở TCP/UDP"), Utils.T("Allow TCP/UDP", "Mở TCP/UDP"), true, true);
                case "OutboundOnly":
                    return (Utils.T("Block (Default)", "Chặn (mặc định)"), Utils.T("Allow Outbound", "Mở Chiều Ra"), false, true);
                case "OnlySpecifiedPorts":
                {
                    string inTxt = string.Join(" ", new[] { string.IsNullOrEmpty(ex.InTcpPorts) ? "" : $"TCP:{ex.InTcpPorts}", string.IsNullOrEmpty(ex.InUdpPorts) ? "" : $"UDP:{ex.InUdpPorts}" }.Where(s => s.Length > 0));
                    string outTxt = string.Join(" ", new[] { string.IsNullOrEmpty(ex.OutTcpPorts) ? "" : $"TCP:{ex.OutTcpPorts}", string.IsNullOrEmpty(ex.OutUdpPorts) ? "" : $"UDP:{ex.OutUdpPorts}" }.Where(s => s.Length > 0));
                    return (string.IsNullOrEmpty(inTxt) ? "-" : inTxt, string.IsNullOrEmpty(outTxt) ? "-" : outTxt, !string.IsNullOrEmpty(inTxt), !string.IsNullOrEmpty(outTxt));
                }
                case "RuleList":
                {
                    var rules = ex.Rules ?? new List<GranularRule>();
                    int inAllow = rules.Count(r => !r.Disabled && (r.Direction == "In" || r.Direction == "InOut") && r.Action == "Allow");
                    int inBlock = rules.Count(r => !r.Disabled && (r.Direction == "In" || r.Direction == "InOut") && r.Action == "Block");
                    int outAllow = rules.Count(r => !r.Disabled && (r.Direction == "Out" || r.Direction == "InOut") && r.Action == "Allow");
                    int outBlock = rules.Count(r => !r.Disabled && (r.Direction == "Out" || r.Direction == "InOut") && r.Action == "Block");
                    string inTxt = (inAllow + inBlock) == 0 ? "-" : $"Allow:{inAllow} / Block:{inBlock}";
                    string outTxt = (outAllow + outBlock) == 0 ? "-" : $"Allow:{outAllow} / Block:{outBlock}";
                    return (inTxt, outTxt, (inAllow + inBlock) > 0, (outAllow + outBlock) > 0);
                }
                default:
                    return ("-", "-", false, false);
            }
        }

        private static string FormatAppCommentNote(AppException ex)
        {
            string baseComment = ex.Id switch
            {
                "sys-sshd" => Utils.T("[Default IN/OUT] Anti-Lockout OpenSSH Daemon (all ports/protocols)", "[Mặc định IN/OUT] Dịch vụ OpenSSH (tránh mất SSH)"),
                "sys-ssh-service" => Utils.T("[Default IN/OUT] Anti-Lockout OpenSSH Debian/Ubuntu (all ports/protocols)", "[Mặc định IN/OUT] Dịch vụ OpenSSH Debian/Ubuntu (tránh mất SSH)"),
                "sys-dns-resolved" => Utils.T("[Default OUT] DNS (53), DoT (853), mDNS LAN (5353), LLMNR LAN (5355) — tighten 5353/5355 if unused on server", "[Mặc định OUT] DNS (53), DNS-over-TLS (853), mDNS (5353), LLMNR (5355) — có thể bỏ 5353/5355 trên VPS"),
                "sys-timesyncd" => Utils.T("[Default OUT] NTP Time Sync (UDP 123)", "[Mặc định OUT] Đồng bộ giờ NTP (UDP 123)"),
                "sys-chronyd" => Utils.T("[Default IN/OUT] Chrony NTP (UDP 123 IN/OUT — remove IN 123 if client-only)", "[Mặc định IN/OUT] Chrony NTP (UDP 123 vào/ra — bỏ IN 123 nếu chỉ làm client)"),
                "sys-networkmanager" => Utils.T("[Default IN/OUT] DHCPv4 (67/68) & DHCPv6 (546/547)", "[Mặc định IN/OUT] Cấp IP động DHCPv4 (67/68) & DHCPv6 (546/547)"),
                "sys-apt-http" => Utils.T("[Default OUT] APT Package Manager HTTP/HTTPS (TCP 80,443)", "[Mặc định OUT] Cập nhật gói APT (TCP 80,443)"),
                "sys-apt-https" => Utils.T("[Default OUT] APT Package Manager HTTPS (TCP 443)", "[Mặc định OUT] Cập nhật gói APT HTTPS (TCP 443)"),
                "sys-dnf-python" => Utils.T("[Default OUT] DNF/YUM Package Manager (TCP 80,443)", "[Mặc định OUT] Cập nhật gói DNF/YUM (TCP 80,443)"),
                _ => ex.Comment ?? ""
            };
            return string.IsNullOrEmpty(ex.ExpectedSha256) ? baseComment : $"[SHA256] {baseComment}".Trim();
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
                var (inDesc, outDesc, hasIn, hasOut) = DescribeAppDirections(ex);
                if (!MatchesDirFilter(hasIn, hasOut)) continue;
                string commentTxt = FormatAppCommentNote(ex);
                if (q.Length > 0 && ex.Target.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && commentTxt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && inDesc.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && outDesc.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                var li = new ListViewItem(new[] { ex.Target, ex.SubjectKind, ex.PolicyKind, inDesc, outDesc, commentTxt }) { Tag = ex };
                if (ex.Disabled) li.BackColor = grayBg;
                else if (ex.PolicyKind == "HardBlock" || (ex.PolicyKind == "RuleList" && ex.Rules != null && ex.Rules.Count > 0 && ex.Rules.All(r => r.Action == "Block"))) li.BackColor = redBg;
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
                var li = new ListViewItem(new[] { p, Utils.T("Global (All Apps)", "Toàn hệ thống"), "⇅ IN+OUT / tcp+udp (IPv4+IPv6)", "*", statusTxt }) { Tag = ("BLOCK_PORT", p) };
                li.BackColor = active ? redBg : grayBg;
                lvPorts.Items.Add(li);
            }
            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.PolicyKind != "RuleList" || ex.Rules == null) continue;
                foreach (var gr in ex.Rules)
                {
                    bool rIn = !string.Equals(gr.Direction, "Out", StringComparison.OrdinalIgnoreCase);
                    bool rOut = !string.Equals(gr.Direction, "In", StringComparison.OrdinalIgnoreCase);
                    if (!MatchesDirFilter(rIn, rOut)) continue;
                    string portTxt = (!string.IsNullOrEmpty(gr.LocalPorts) && !string.IsNullOrEmpty(gr.RemotePorts))
                        ? $"L:{gr.LocalPorts} R:{gr.RemotePorts}"
                        : (!string.IsNullOrEmpty(gr.LocalPorts) ? gr.LocalPorts! : (gr.RemotePorts ?? ""));
                    if (string.IsNullOrEmpty(portTxt)) continue;
                    string nativeTag = PortRuleHelper.ResolveGranularNativeBackend(ex, gr);
                    string scopeLabel = ex.SubjectKind == "Global"
                        ? (string.IsNullOrEmpty(nativeTag) ? Utils.T("Global (All Apps)", "Toàn hệ thống") : $"{Utils.T("Global", "Toàn hệ thống")} [{nativeTag.ToUpperInvariant()}]")
                        : $"{ex.SubjectKind}: {ex.Target}";
                    string ipFamily = Utils.DescribeRuleIpFamily(gr.RemoteAddresses, ex.SubjectKind);
                    string dirProto = $"{FormatDirBadge(gr.Direction)} / {(string.Equals(gr.Protocol, "tcpudp", StringComparison.OrdinalIgnoreCase) ? "tcp+udp" : gr.Protocol)} ({ipFamily})";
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

            PopulateIpOrLanListView(lvIps, wantLan: false, cfg, q, redBg, grayBg);
            PopulateIpOrLanListView(lvLan, wantLan: true, cfg, q, redBg, grayBg);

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
            lvKernel.Items.Add(new ListViewItem(new[] { "AllowLocalSubnet (LAN)", cfg.AllowLocalSubnet ? Utils.T("Enabled (IN & OUT Allowed)", "Đang bật (Mở LAN Vào & Ra)") : Utils.T("Disabled (Strict Default: LAN Blocked)", "Đang tắt (Mặc định chặn LAN)"), Utils.T("Control whether private LAN subnets are allowed by default (RFC1918/ULA/Link-Local)", "Bật/tắt quyền mở mạng LAN nội bộ mặc định cả Chiều Vào & Chiều Ra") }) { BackColor = cfg.AllowLocalSubnet ? Color.Empty : redBg });
            var activeSys = new List<string>();
            if (cfg.AppExceptions.Any(e => !e.Disabled && (e.Id == "sys-sshd" || e.Id == "sys-ssh-service"))) activeSys.Add("SSH");
            var dnsEx = cfg.AppExceptions.FirstOrDefault(e => !e.Disabled && e.Id == "sys-dns-resolved");
            if (dnsEx != null)
            {
                bool hasMdns = (dnsEx.OutUdpPorts ?? "").Contains("5353") || (dnsEx.OutUdpPorts ?? "").Contains("5355");
                activeSys.Add(hasMdns ? "DNS(53/853+mDNS)" : "DNS(53/853)");
            }
            if (cfg.AppExceptions.Any(e => !e.Disabled && (e.Id == "sys-timesyncd" || e.Id == "sys-chronyd"))) activeSys.Add("NTP(123)");
            if (cfg.AppExceptions.Any(e => !e.Disabled && e.Id == "sys-networkmanager")) activeSys.Add("DHCP(67/68)");
            if (cfg.AppExceptions.Any(e => !e.Disabled && (e.Id == "sys-apt-http" || e.Id == "sys-apt-https" || e.Id == "sys-dnf-python"))) activeSys.Add("APT/DNF(80/443)");
            string sysSummary = activeSys.Count == 0
                ? Utils.T("Protected SSH Port only (Strict)", "Chỉ giữ Cổng SSH bảo vệ (Siêu chặt)")
                : string.Join(" | ", activeSys);
            lvKernel.Items.Add(new ListViewItem(new[] { Utils.T("Startup System Services (sys-*)", "Dịch vụ hệ thống đang mở (sys-*)"), sysSummary, Utils.T("Optional services are OFF until enabled in 'Startup Ports Wizard...' or Apps tab", "Các dịch vụ tùy chọn mặc định TẮT cho tới khi bật trong 'Wizard mở cổng mặc định...'") }));
            lvKernel.Items.Add(new ListViewItem(new[] { Utils.T("Default Hard-Blocked Ports (Blocklist)", "Cổng chặn cứng mặc định (Blocklist)"), string.IsNullOrWhiteSpace(cfg.Blocklists.CustomBlockedPorts) ? "-" : cfg.Blocklists.CustomBlockedPorts!, Utils.T("Blocked in kernel prerouting/input/output (TCP+UDP, IN & OUT)", "Chặn cứng cả 2 chiều Vào & Ra ở tầng kernel nftables") }) { BackColor = (cfg.Blocklists.EnableBlocklists && cfg.Blocklists.EnablePortBlocklist) ? redBg : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "Blocklists Master Switch", cfg.Blocklists.EnableBlocklists ? $"Enabled (Ports:{cfg.Blocklists.EnablePortBlocklist}, Hosts:{cfg.Blocklists.EnableHostsBlocklist})" : "Disabled", Utils.T("Global blocklists for Ports, IPs and /etc/hosts", "Công tắc tổng chặn cổng, IP và tên miền") }) { BackColor = cfg.Blocklists.EnableBlocklists ? Color.Empty : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "Auto-Ban Brute-Force", cfg.AutoBan.Enabled ? $"Enabled ({cfg.AutoBan.Threshold} hits/{cfg.AutoBan.WindowSec}s -> {cfg.AutoBan.DurationMins}m)" : "Disabled", Utils.T("Automatically temporary-ban IPs spamming blocked ports", "Tự động cấm IP tấn công dò cổng lặp lại") }) { BackColor = cfg.AutoBan.Enabled ? Color.Empty : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "Security Webhook Alerts", cfg.Webhook.Enabled ? $"Enabled ({(string.IsNullOrEmpty(cfg.Webhook.Url) ? "No URL" : "Configured")})" : "Disabled", Utils.T("Push real-time alerts to Telegram / Discord / Slack", "Đẩy cảnh báo bảo mật về Telegram / Discord / Slack") }) { BackColor = cfg.Webhook.Enabled ? Color.Empty : grayBg });
            lvKernel.Items.Add(new ListViewItem(new[] { "OS / SELinux", $"{CurrentStatus.OSPrettyName} ({CurrentStatus.SELinuxMode})", $"Kernel {CurrentStatus.KernelVersion}" }));
            lvKernel.EndUpdate();
            RenderDocker();
            RenderDomains();
            tpApps.Text = $"{Utils.T("Applications & Services", "Ứng dụng & Dịch vụ")} ({lvApps.Items.Count})";
            tpPorts.Text = $"{Utils.T("Ports", "Cổng (Ports)")} ({lvPorts.Items.Count})";
            tpIps.Text = $"{Utils.T("IP Internet", "IP Internet")} ({lvIps.Items.Count})";
            tpLan.Text = $"{Utils.T("LAN Network", "Mạng LAN")} ({lvLan.Items.Count})";
            tpIf.Text = $"{Utils.T("Network Interfaces", "Card mạng")} ({lvIfaces.Items.Count})";
        }

        private void PopulateIpOrLanListView(ListView targetLv, bool wantLan, LinuxFwServerConfig cfg, string q, Color redBg, Color grayBg)
        {
            int topIdx = CaptureTopIndex(targetLv);
            targetLv.BeginUpdate();
            targetLv.Items.Clear();

            if (wantLan && MatchesDirFilter(true, true))
            {
                var zp = ZonePolicyHelper.Resolve(cfg);
                string inDesc = ZonePolicyHelper.FormatShortVi(zp.InboundLan, true);
                string outDesc = ZonePolicyHelper.FormatShortVi(zp.OutboundLan, false);
                bool anyBlockAll = zp.InboundLan == ZonePolicyHelper.BlockAll || zp.OutboundLan == ZonePolicyHelper.BlockAll;
                var autoItem = new ListViewItem(new[]
                {
                    "LocalSubnet (LAN)",
                    inDesc,
                    outDesc,
                    "any",
                    anyBlockAll ? Utils.T("BlockAll LAN (No Exceptions) overrides Allow LAN rules", "Chặn toàn bộ LAN (Không ngoại lệ) đang ghi đè luật LAN") : "Directional LAN Policy"
                });
                if (anyBlockAll) autoItem.BackColor = redBg;
                else if (zp.InboundLan != ZonePolicyHelper.AllowAll && zp.OutboundLan != ZonePolicyHelper.AllowAll) autoItem.BackColor = grayBg;
                targetLv.Items.Add(autoItem);
            }

            foreach (var lr in cfg.LanRules)
            {
                if (Utils.IsLanAddressSpec(lr.Address) != wantLan) continue;
                bool aIn = !string.Equals(lr.InboundAction, "Default", StringComparison.OrdinalIgnoreCase);
                bool aOut = !string.Equals(lr.OutboundAction, "Default", StringComparison.OrdinalIgnoreCase);
                if (!MatchesDirFilter(aIn || !aOut, aOut || !aIn)) continue;
                string inCol = string.IsNullOrEmpty(lr.InboundPorts) ? lr.InboundAction : $"{lr.InboundAction} :{lr.InboundPorts}";
                string outCol = string.IsNullOrEmpty(lr.OutboundPorts) ? lr.OutboundAction : $"{lr.OutboundAction} :{lr.OutboundPorts}";
                string noteCol = lr.Enabled ? (lr.Note ?? "") : $"Disabled {lr.Note}".Trim();
                if (q.Length > 0 && lr.Address.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && inCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && outCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && noteCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                var li = new ListViewItem(new[] { lr.Address, inCol, outCol, lr.Protocol, noteCol }) { Tag = lr };
                if (!lr.Enabled) li.BackColor = grayBg;
                else if (lr.InboundAction == "Block" || lr.OutboundAction == "Block") li.BackColor = redBg;
                targetLv.Items.Add(li);
            }

            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.PolicyKind != "RuleList" || ex.Rules == null) continue;
                foreach (var gr in ex.Rules)
                {
                    if (string.IsNullOrEmpty(gr.RemoteAddresses)) continue;
                    if (Utils.IsLanAddressSpec(gr.RemoteAddresses) != wantLan) continue;
                    bool rIn = !string.Equals(gr.Direction, "Out", StringComparison.OrdinalIgnoreCase);
                    bool rOut = !string.Equals(gr.Direction, "In", StringComparison.OrdinalIgnoreCase);
                    if (!MatchesDirFilter(rIn, rOut)) continue;
                    string pt = !string.IsNullOrEmpty(gr.LocalPorts) ? gr.LocalPorts! : (!string.IsNullOrEmpty(gr.RemotePorts) ? gr.RemotePorts! : "*");
                    bool isDis = ex.Disabled || gr.Disabled;
                    string noteCol = $"{(isDis ? "Disabled " : "")}{(ex.SubjectKind == "Global" ? "Global" : ex.Target)} {gr.Name}".Trim();
                    string inCol = rIn ? $"{gr.Action} :{pt}" : "-";
                    string outCol = rOut ? $"{gr.Action} :{pt}" : "-";
                    if (q.Length > 0 && gr.RemoteAddresses!.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && noteCol.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0 && pt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                        continue;
                    var li = new ListViewItem(new[] { gr.RemoteAddresses!, inCol, outCol, gr.Protocol, noteCol }) { Tag = ("APP_GR_IP", ex.Id, gr.Id) };
                    if (isDis) li.BackColor = grayBg;
                    else if (string.Equals(gr.Action, "Block", StringComparison.OrdinalIgnoreCase)) li.BackColor = redBg;
                    targetLv.Items.Add(li);
                }
            }

            targetLv.EndUpdate();
            RestoreTopIndex(targetLv, topIdx);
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
                string fwState = d.HostPort <= 0 ? "-" : DockerPortPolicyHelper.DescribeDockerPortState(cfg, d.HostPort, d.Protocol, out isBlocked, out isAllowed);
                var docRule = FindMatchingDockerRule(cfg, d.ContainerName, d.ContainerIP);
                if (docRule != null && docRule.Enabled)
                {
                    string cDesc = FormatDockerRuleSummary(docRule);
                    fwState = d.HostPort <= 0 ? cDesc : $"{fwState} | {cDesc}";
                    if (docRule.OutboundPolicy == "BlockAll" || docRule.OutboundPolicy == "BlockInternet" || !string.IsNullOrWhiteSpace(docRule.BlockRemoteIps))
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
                    dr.Enabled ? "Rule Active" : "Disabled", "-", "any", FormatDockerRuleSummary(dr)
                }) { Tag = dr };
                if (!dr.Enabled) li.BackColor = grayBg;
                else if (dr.OutboundPolicy == "BlockAll" || dr.OutboundPolicy == "BlockInternet" || !string.IsNullOrWhiteSpace(dr.BlockRemoteIps)) li.BackColor = redBg;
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

        private static string FormatDockerRuleSummary(DockerContainerRule dr)
        {
            var parts = new List<string> { dr.OutboundPolicy == "BlockInternet" ? "LAN Only" : $"Out:{dr.OutboundPolicy}" };
            if (!string.IsNullOrWhiteSpace(dr.AllowRemoteIps)) parts.Add($"AllowIP:{dr.AllowRemoteIps}");
            if (!string.IsNullOrWhiteSpace(dr.BlockRemoteIps)) parts.Add($"BlockIP:{dr.BlockRemoteIps}");
            return string.Join(" | ", parts);
        }

        private async Task ApplyDockerContainerPolicyAsync(string policy)
        {
            if (!RequireAgentForFeature("Kiểm soát Container ra Internet / IP / Cô lập", "Container Outbound / IP / Isolation")) return;
            if (lvDocker.SelectedItems.Count == 0) return;

            bool isIpListOp = policy == "AllowContainerIps" || policy == "BlockContainerIps";
            string? ipList = null;
            if (isIpListOp)
            {
                bool isAllow = policy == "AllowContainerIps";
                string? raw = PromptSimple(
                    isAllow ? Utils.T("Container: Allow IP / Multiple IPs", "Container: Cho phép IP / nhiều IP") : Utils.T("Container: Block IP / Multiple IPs", "Container: Chặn IP / nhiều IP"),
                    isAllow
                        ? Utils.T("Enter remote IP/CIDR(s) to ALLOW for selected container(s) (comma-separated, leave blank to clear):", "Nhập IP hoặc nhiều IP/CIDR (cách nhau dấu phẩy) để CHO PHÉP cho container:")
                        : Utils.T("Enter remote IP/CIDR(s) to BLOCK for selected container(s) (comma-separated, leave blank to clear):", "Nhập IP hoặc nhiều IP/CIDR (cách nhau dấu phẩy) để CHẶN đối với container:"),
                    isAllow ? "172.16.10.143" : "45.1.2.3, 10.0.0.50");
                if (raw == null) return;
                if (!string.IsNullOrWhiteSpace(raw) && !DockerPortPolicyHelper.TryNormalizeIpOrCidrList(raw, out ipList))
                {
                    MessageBox.Show(this, Utils.T("Invalid IP or CIDR list (e.g. 172.16.10.143, 192.168.1.0/24).", "Danh sách IP / CIDR không hợp lệ (vd: 172.16.10.143, 192.168.1.0/24)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }

            var cfg = CurrentStatus.Config;
            bool changed = false;

            foreach (ListViewItem li in lvDocker.SelectedItems)
            {
                if (li.Tag is DockerContainerRule existingRule)
                {
                    if (policy == "Clear") cfg.DockerRules.RemoveAll(x => x.Id == existingRule.Id);
                    else if (policy == "AllowContainerIps") { existingRule.AllowRemoteIps = string.IsNullOrWhiteSpace(ipList) ? null : ipList; existingRule.Enabled = true; }
                    else if (policy == "BlockContainerIps") { existingRule.BlockRemoteIps = string.IsNullOrWhiteSpace(ipList) ? null : ipList; existingRule.Enabled = true; }
                    else { existingRule.OutboundPolicy = policy; existingRule.Enabled = true; }
                    changed = true;
                    continue;
                }
                if (li.Tag is DockerPortBinding d)
                {
                    var cur = FindMatchingDockerRule(cfg, d.ContainerName, d.ContainerIP);
                    if (policy == "Clear")
                    {
                        cfg.DockerRules.RemoveAll(x => string.Equals(x.ContainerName, d.ContainerName, StringComparison.OrdinalIgnoreCase));
                        changed = true;
                        continue;
                    }
                    string addr = !string.IsNullOrWhiteSpace(cur?.Address) ? cur!.Address : d.ContainerIP;
                    if (string.IsNullOrWhiteSpace(addr))
                    {
                        addr = PromptSimple(Utils.T("Container IP / Bridge CIDR", "Nhập IP Container hoặc Subnet Bridge"),
                            Utils.T($"Enter IP/CIDR for container '{d.ContainerName}' (e.g. 172.17.0.2):", $"Nhập IP/CIDR của container '{d.ContainerName}' (vd: 172.17.0.2):"), "172.17.0.0/16") ?? "";
                        if (string.IsNullOrWhiteSpace(addr)) continue;
                    }
                    if (cur == null)
                    {
                        cur = new DockerContainerRule
                        {
                            Enabled = true,
                            ContainerName = d.ContainerName,
                            NetworkName = d.NetworkName,
                            Address = addr.Trim(),
                            OutboundPolicy = isIpListOp ? (cfg.DockerDefaultOutbound ?? "AllowAll") : policy
                        };
                        cfg.DockerRules.Add(cur);
                    }
                    cur.Enabled = true;
                    cur.Address = addr.Trim();
                    if (policy == "AllowContainerIps") cur.AllowRemoteIps = string.IsNullOrWhiteSpace(ipList) ? null : ipList;
                    else if (policy == "BlockContainerIps") cur.BlockRemoteIps = string.IsNullOrWhiteSpace(ipList) ? null : ipList;
                    else cur.OutboundPolicy = policy;
                    cur.Note = FormatDockerRuleSummary(cur);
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

        private async Task ApplyDockerPortPolicyAsync(string policy)
        {
            if (lvDocker.SelectedItems.Count == 0) return;
            var targets = new List<DockerPortBinding>();
            foreach (ListViewItem li in lvDocker.SelectedItems)
                if (li.Tag is DockerPortBinding d && d.HostPort > 0) targets.Add(d);
            if (targets.Count == 0) return;

            string? specificIps = null;
            if (policy == "SpecificIps" || policy == "AddAllowIps" || policy == "BlockIps")
            {
                string portsLabel = string.Join(", ", targets.Select(t => $"{t.HostPort}/{t.Protocol}").Distinct());
                string title = policy == "BlockIps"
                    ? Utils.T("Docker Port: Block IP / Multiple IPs", "Docker: Chặn IP / nhiều IP vào Cổng")
                    : (policy == "AddAllowIps"
                        ? Utils.T("Docker Port: Allow Additional IP / Multiple IPs", "Docker: Cho phép thêm IP / nhiều IP vào Cổng")
                        : Utils.T("Docker Port: Allow Specific IP(s) Only", "Docker: Chỉ cho phép IP / nhiều IP vào Cổng"));
                string prompt = policy == "BlockIps"
                    ? Utils.T($"Enter IP/CIDR(s) to BLOCK on port {portsLabel} (comma-separated):", $"Nhập IP hoặc nhiều IP/CIDR muốn CHẶN vào cổng {portsLabel} (cách nhau dấu phẩy):")
                    : (policy == "AddAllowIps"
                        ? Utils.T($"Enter IP/CIDR(s) to ALLOW on port {portsLabel} (comma-separated):", $"Nhập IP hoặc nhiều IP/CIDR muốn CHO PHÉP thêm vào cổng {portsLabel} (cách nhau dấu phẩy):")
                        : Utils.T($"Only allow these IP/CIDR(s) to reach port {portsLabel} (all other IPs blocked in prerouting):", $"Nhập IP hoặc nhiều IP/CIDR được phép vào cổng {portsLabel} (mọi IP khác bị chặn trước Docker NAT):"));
                string? raw = PromptSimple(title, prompt, policy == "BlockIps" ? "45.1.2.3, 45.1.2.4" : "172.16.10.143");
                if (string.IsNullOrWhiteSpace(raw)) return;
                if (!DockerPortPolicyHelper.TryNormalizeIpOrCidrList(raw!, out specificIps))
                {
                    MessageBox.Show(this, Utils.T("Invalid IP or CIDR list (example: 172.16.10.143, 192.168.1.0/24).", "Danh sách IP / CIDR không hợp lệ (vd: 172.16.10.143, 192.168.1.0/24)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }

            var cfg = CurrentStatus.Config;
            string nb = Ssh.IsAgentInstalled ? string.Empty : PortRuleHelper.ResolveDefaultNativeBackend(CurrentStatus);
            foreach (var d in targets)
                DockerPortPolicyHelper.ApplyDockerPortPolicyToConfig(cfg, d, policy, nb, specificIps);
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

        private async Task SyncDomainUrlFeedsAsync()
        {
            var enabled = Config.Subscriptions.Where(s => s.Enabled && s.IsDomains && !string.IsNullOrWhiteSpace(s.Url)).ToList();
            if (enabled.Count == 0)
            {
                MessageBox.Show(this, Utils.T("No enabled Domain URL Feeds configured. Add/enable feeds in 'Blocklists & URL Feeds'.", "Chưa có nguồn URL tên miền nào đang bật. Hãy thêm nguồn trong mục 'Soạn Blocklists & URL Feeds'."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            UseWaitCursor = true;
            int total = 0;
            try
            {
                foreach (var s in enabled)
                {
                    string dl = await BlocklistSyncHelper.DownloadTextAsync(s.Url);
                    HostsRawText = BlocklistSyncHelper.MergeDownloadedHostsText(HostsRawText, dl, s.Name, out int c).Replace("\r\n", "\n");
                    s.LastUpdatedUtc = DateTime.UtcNow;
                    s.LastEntryCount = c;
                    total += c;
                }
                AppConfigStore.Save(Config);
                System.IO.File.WriteAllText(AppPaths.HostsBlocklistCachePath, HostsRawText);
                CurrentStatus.Config.Blocklists.EnableBlocklists = true;
                CurrentStatus.Config.Blocklists.EnableHostsBlocklist = true;
                await SaveBlocklistAndHostsAsync();
                if (!IsClosingOrDisposed)
                    MessageBox.Show(this, Utils.T($"Synced {total} domain entry(s) from {enabled.Count} feed(s).", $"Đã cập nhật {total} tên miền từ {enabled.Count} nguồn URL."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            finally { if (!IsClosingOrDisposed) UseWaitCursor = false; }
        }

        private async Task SaveConfigAsync()
        {
            if (IsClosingOrDisposed) return;
            UseWaitCursor = true;
            lblStatus.Text = Utils.T("Applying firewall rules via SSH...", "Đang lưu và áp dụng quy tắc lên Linux...");
            try
            {
                if (Config.AutoBackupOnChange) PortableBackupHelper.AutoRotateBackup();
                await Ssh.PushServerConfigAsync(CurrentStatus.Config);
                if (!IsClosingOrDisposed) await ReloadAsync();
            }
            finally
            {
                if (!IsClosingOrDisposed) UseWaitCursor = false;
            }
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

        private async Task SetSelectedAppDirectionRuleAsync(string direction, string action)
        {
            if (!RequireAgentForFeature("Chính sách theo Ứng dụng", "Per-App Policy")) return;
            if (lvApps.SelectedItems.Count == 0) return;
            foreach (ListViewItem li in lvApps.SelectedItems)
            {
                if (li.Tag is AppException ex)
                {
                    ex.Disabled = false;
                    ex.PolicyKind = "RuleList";
                    ex.Rules ??= new List<GranularRule>();
                    ex.Rules.RemoveAll(r => string.Equals(r.Direction, direction, StringComparison.OrdinalIgnoreCase) && string.IsNullOrEmpty(r.RemoteAddresses) && string.IsNullOrEmpty(r.LocalPorts) && string.IsNullOrEmpty(r.RemotePorts));
                    ex.Rules.Insert(0, new GranularRule { Action = action, Direction = direction, Protocol = "tcpudp", Name = $"{action} {direction}" });
                }
            }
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

        private async Task AddGlobalPortRuleAsync(string action, string direction = "In")
        {
            var seed = new PortRuleEditModel
            {
                Action = action,
                SubjectKind = "Global",
                Target = "*",
                Direction = direction,
                Protocol = "tcp",
                LocalPorts = direction == "Out" ? "" : "8080",
                RemotePorts = direction == "Out" ? "443" : "",
                RemoteAddresses = "*",
                NativeBackend = PortRuleHelper.ResolveDefaultNativeBackend(CurrentStatus),
                Name = $"Manual {action} ({direction})"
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

        private async Task SetSelectedPortDirectionAsync(string newDir)
        {
            if (lvPorts.SelectedItems.Count == 0) return;
            bool changed = false;
            foreach (ListViewItem li in lvPorts.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string, string> tag && tag.Item1 == "APP_GR")
                {
                    var gr = CurrentStatus.Config.AppExceptions.FirstOrDefault(x => x.Id == tag.Item2)?.Rules?.FirstOrDefault(r => r.Id == tag.Item3);
                    if (gr == null) continue;
                    string port = !string.IsNullOrEmpty(gr.LocalPorts) ? gr.LocalPorts! : (gr.RemotePorts ?? "");
                    gr.Direction = newDir;
                    if (!string.IsNullOrEmpty(port))
                    {
                        gr.LocalPorts = (newDir == "In" || newDir == "InOut") ? port : null;
                        gr.RemotePorts = (newDir == "Out" || newDir == "InOut") ? port : null;
                    }
                    changed = true;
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

        private async Task AddLanRuleAsync(string inAction, string outAction, string defaultAddr)
        {
            var seed = new LanIpRule
            {
                Enabled = true,
                Address = defaultAddr,
                Protocol = "any",
                InboundAction = inAction,
                OutboundAction = outAction,
                NativeBackend = PortRuleHelper.ResolveDefaultNativeBackend(CurrentStatus),
                Note = $"Manual In:{inAction}/Out:{outAction}"
            };
            using var dlg = new LanRuleEditorForm(seed, Config, CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            CurrentStatus.Config.LanRules.Add(dlg.Result);
            await SaveConfigAsync();
        }

        private async Task EditSelectedIpRuleAsync(ListView lv)
        {
            if (lv.SelectedItems.Count != 1) return;
            object? tag = lv.SelectedItems[0].Tag;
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

        private async Task ToggleIpRuleEnabledAsync(ListView lv)
        {
            if (lv.SelectedItems.Count == 0) return;
            bool changed = false;
            foreach (ListViewItem li in lv.SelectedItems)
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

        private async Task DeleteSelectedIpsAsync(ListView lv)
        {
            if (lv.SelectedItems.Count == 0) return;
            var ids = new HashSet<string>();
            foreach (ListViewItem li in lv.SelectedItems)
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

        internal static void ShowDefaultPortsGuide(IWin32Window? owner, AppConfig cfg, int sshPort = 22)
        {
            if (sshPort <= 0 || sshPort > 65535) sshPort = 22;
            string note = Utils.IsVietnameseUi
                ? $@"GHI CHÚ CÁC CỔNG MẶC ĐỊNH KHI BẬT LINUXFW (CHẾ ĐỘ NORMAL)
====================================================================

1. CHẾ ĐỘ MẶC ĐỊNH CHẶN TOÀN BỘ (STRICT DEFAULT-DENY):
  • SSH Bảo vệ (Anti-Lockout): TCP {sshPort} (Chiều Vào dport {sshPort} & Chiều Ra sport {sshPort})
  • sshd.service / ssh.service: Mở sẵn để giữ kết nối OpenSSH
  • Mạng LAN nội bộ (AllowLocalSubnet): TẮT mặc định — Chặn toàn bộ LAN Vào & Ra cho tới khi bạn tự bật hoặc mở trong Wizard.
  • Các dịch vụ hệ thống tùy chọn (DNS 53/853, mDNS/LLMNR 5353/5355, NTP 123, DHCP 67/68/546/547, apt/dnf 80/443):
      - TẮT mặc định cho tới khi bạn tích chọn trong 'Wizard mở cổng mặc định...' khi cài hoặc bật LinuxFW.
      - Lưu ý bảo mật: Cổng UDP 5353 (mDNS) & UDP 5355 (LLMNR) được tách riêng khỏi DNS chuẩn (53/853) để tránh rủi ro LAN trên VPS.

2. NGOẠI LỆ KẾT NỐI NỀN TẢNG:
  • Loopback (lo): Mở toàn bộ 127.0.0.1 / ::1
  • Trạng thái kết nối hợp lệ (ct state established,related): Luôn cho gói trả lời đi qua
  • ICMP Ping (IcmpPingMode = AllowAll): Cho phép Ping cho tới khi đổi sang BlockInternet/BlockAll
  • Docker Container Chiều Ra (DockerDefaultOutbound = AllowAll): Chỉnh được ngay trong Wizard hoặc tab Docker

3. CÁC CỔNG MẶC ĐỊNH BỊ CHẶN CỨNG (BLOCKLIST CẢ 2 CHIỀU Vào & Ra - TCP/UDP):
  • 23 (Telnet), 135, 137, 138, 139, 445 (RPC / NetBIOS / SMB), 1900 (SSDP), 4444, 31337

4. TÓM TẮT CHIỀU VÀO / CHIỀU RA KHI MỞ CHẾ ĐỘ NORMAL:
  • Chiều Vào (IN) từ Internet: CHẶN MẶC ĐỊNH (chỉ mở cổng SSH {sshPort} và các rule bạn thêm)
  • Chiều Ra (OUT) ra Internet: CHẶN MẶC ĐỊNH (chỉ mở các dịch vụ hệ thống ở mục 1 hoặc App bạn cho phép)
  • Nếu muốn App tự do gọi ra Internet: dùng chế độ 'Mở chiều ra & chặn chiều vào (AllowOutgoing)'."
                : $@"DEFAULT OPEN & BLOCKED PORTS WHEN ENABLING LINUXFW (NORMAL MODE)
====================================================================

1. STRICT DEFAULT-DENY DEFAULTS:
  • Protected SSH Port (Anti-Lockout): TCP {sshPort} (Inbound dport {sshPort} & Outbound reply sport {sshPort})
  • sshd.service / ssh.service: Pre-enabled for OpenSSH access
  • Local Network / LAN (AllowLocalSubnet): OFF by default — LAN IN & OUT blocked until explicitly enabled in the Startup Wizard or IP tab.
  • Optional OS Services (DNS 53/853, mDNS/LLMNR 5353/5355, NTP 123, DHCP 67/68/546/547, apt/dnf 80/443):
      - OFF by default until checked in the 'Startup Ports Wizard...' when installing or enabling LinuxFW.
      - Note: UDP 5353 (mDNS) & UDP 5355 (LLMNR) are kept separate from standard DNS (53/853) for safer VPS hardening.

2. CORE NETWORK EXCEPTIONS:
  • Loopback (lo): Always allowed (127.0.0.1 / ::1)
  • Established / Related traffic: Return packets allowed
  • ICMP Ping (IcmpPingMode = AllowAll): Permitted until changed to BlockInternet / BlockAll
  • Docker Container Outbound (DockerDefaultOutbound = AllowAll): Configurable in Startup Wizard or Docker tab

3. DEFAULT HARD-BLOCKED PORTS (BLOCKLIST BOTH IN & OUT, TCP+UDP):
  • 23 (Telnet), 135, 137, 138, 139, 445 (RPC / NetBIOS / SMB), 1900 (SSDP), 4444, 31337

4. DIRECTION POLICY SUMMARY (NORMAL MODE):
  • Inbound (IN) from Internet: Blocked by default except SSH {sshPort} and explicit Allow rules.
  • Outbound (OUT) to Internet: Blocked by default except system essentials above and permitted Apps.
  • Switch to 'Allow Out & Block In (AllowOutgoing)' if you want all Apps permitted Outbound by default.";

            using var dlg = new Form
            {
                Text = Utils.T("LinuxFW Default Open & Blocked Ports Note", "Ghi chú Cổng mặc định mở & chặn trên LinuxFW"),
                Icon = AppIcons.ShieldBlue,
                FormBorderStyle = FormBorderStyle.Sizable,
                MaximizeBox = true,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(760, 520),
                MinimumSize = new Size(580, 400)
            };
            var txt = new TextBox
            {
                Dock = DockStyle.Fill,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Font = new Font("Consolas", 9.5f),
                Text = note.Replace("\r\n", "\n").Replace("\n", "\r\n"),
                SelectionStart = 0,
                SelectionLength = 0
            };
            var pnlBottom = new Panel { Dock = DockStyle.Bottom, Height = 44 };
            var btnCopy = new Button { Text = Utils.T("Copy Note", "Sao chép ghi chú"), Location = new Point(12, 8), Size = new Size(145, 28) };
            btnCopy.Click += (_, _) => Clipboard.SetText(txt.Text);
            var btnOk = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(656, 8), Size = new Size(92, 28), Anchor = AnchorStyles.Top | AnchorStyles.Right };
            pnlBottom.Controls.AddRange(new Control[] { btnCopy, btnOk });
            dlg.CancelButton = btnOk;
            dlg.Controls.AddRange(new Control[] { txt, pnlBottom });
            Utils.ApplyTheme(dlg, cfg);
            dlg.ShowDialog(owner);
        }

        private string? PromptSimple(string title, string prompt, string def)
        {
            using var f = new Form { Text = title, Icon = AppIcons.ShieldBlue, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(420, 130) };
            var lbl = new Label { Text = prompt, Location = new Point(12, 12), Size = new Size(396, 20), AutoEllipsis = true };
            var tb = new TextBox { Text = def, Location = new Point(12, 38), Width = 396 };
            var ok = new Button { Text = Utils.T("OK", "Đồng ý"), DialogResult = DialogResult.OK, Location = new Point(236, 80), Size = new Size(84, 28) };
            var cancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(328, 80), Size = new Size(80, 28) };
            f.AcceptButton = ok; f.CancelButton = cancel; f.Controls.AddRange(new Control[] { lbl, tb, ok, cancel });
            Utils.ApplyTheme(f, Config);
            return f.ShowDialog(this) == DialogResult.OK ? tb.Text : null;
        }
    }
}
