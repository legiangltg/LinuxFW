using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class FirewalldRichRuleDialog : Form
    {
        private readonly ComboBox cmbFamily, cmbProto, cmbAction;
        private readonly TextBox txtSource, txtPort, txtLimit;
        public string RichRuleText { get; private set; } = string.Empty;

        public FirewalldRichRuleDialog(AppConfig cfg)
        {
            this.Text = Utils.T("Add firewalld Rich Rule", "Thêm firewalld Rich Rule");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(490, 252);

            int y = 14;
            Controls.Add(new Label { Text = Utils.T("IP Family / Action:", "IP Family / Hành động:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbFamily = new ComboBox { Location = new Point(155, y), Width = 140, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbFamily.Items.AddRange(new object[] { "ipv4", "ipv6" });
            cmbFamily.SelectedIndex = 0;

            cmbAction = new ComboBox { Location = new Point(304, y), Width = 170, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAction.Items.AddRange(new object[] { "accept", "drop", "reject" });
            cmbAction.SelectedIndex = 1;
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Source IP / CIDR:", "IP / CIDR nguồn:"), Location = new Point(14, y + 3), AutoSize = true });
            txtSource = new TextBox { Location = new Point(155, y), Width = 319 };
            Utils.SetPlaceholder(txtSource, "e.g. 203.0.113.5, 192.168.1.0/24");
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Port / Protocol:", "Cổng / Giao thức:"), Location = new Point(14, y + 3), AutoSize = true });
            txtPort = new TextBox { Location = new Point(155, y), Width = 200 };
            Utils.SetPlaceholder(txtPort, "80, 8000-8010");
            cmbProto = new ComboBox { Location = new Point(362, y), Width = 112, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { "tcp", "udp", "any" });
            cmbProto.SelectedIndex = 0;
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Rate Limit (opt):", "Giới hạn tốc độ:"), Location = new Point(14, y + 3), AutoSize = true });
            txtLimit = new TextBox { Location = new Point(155, y), Width = 319 };
            Utils.SetPlaceholder(txtLimit, "e.g. 10/m or 5/s");
            y += 42;

            var btnOk = new Button { Text = Utils.T("Add Rule", "Thêm Rule"), Location = new Point(282, y), Size = new Size(92, 30) };
            btnOk.Click += (_, _) => OnSave();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(382, y), Size = new Size(92, 30) };
            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;

            Controls.AddRange(new Control[] { cmbFamily, cmbAction, txtSource, txtPort, cmbProto, txtLimit, btnOk, btnCancel });
            Utils.ApplyTheme(this, cfg);
        }

        private void OnSave()
        {
            string port = txtPort.Text.Trim();
            if (port.Length > 0 && !PortRuleHelper.IsValidPortSpec(port.Replace(':', '-'), allowStar: false))
            {
                MessageBox.Show(this, Utils.T("Invalid port format.", "Định dạng cổng không hợp lệ."), "firewalld Manager", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (string.IsNullOrWhiteSpace(txtSource.Text) && string.IsNullOrWhiteSpace(port))
            {
                MessageBox.Show(this, Utils.T("Specify at least a source IP/CIDR or a port.", "Vui lòng nhập ít nhất IP nguồn hoặc cổng."), "firewalld Manager", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            RichRuleText = StandaloneFirewallHelper.BuildFwdRichRuleText(
                cmbFamily.SelectedItem?.ToString() ?? "ipv4",
                txtSource.Text,
                port,
                cmbProto.SelectedItem?.ToString() ?? "tcp",
                cmbAction.SelectedItem?.ToString() ?? "drop",
                txtLimit.Text);
            DialogResult = DialogResult.OK;
            Close();
        }
    }

    internal sealed class FirewalldManagerForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly bool AgentInstalled, IsDark;
        private readonly Label lblStatus;
        private readonly TextBox txtSearch, txtRaw;
        private readonly ComboBox cmbZone, cmbTarget;
        private readonly CheckBox chkMasq;
        private readonly Button btnInstall, btnStart, btnStop, btnEnableBoot, btnDisableBoot, btnReload, btnRuntimePerm, btnSetDefZone, btnApplyTarget, btnRefresh;
        private readonly ListView lvSvcPorts, lvSrcIf, lvRich;
        private FirewalldStateSnapshot Current = new();
        private bool Busy, SuppressZoneEvents;

        public FirewalldManagerForm(AppConfig cfg, SshLinuxFwClient ssh, bool agentInstalled)
        {
            Config = cfg;
            Ssh = ssh;
            AgentInstalled = agentInstalled;
            IsDark = Utils.IsDarkModeActive(cfg);

            this.Text = Utils.T("firewalld Manager (Standalone)", "Quản lý firewalld (Riêng biệt)");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1040, 635);
            this.MinimumSize = new Size(880, 540);
            this.KeyPreview = true;

            txtSearch = new TextBox { Location = new Point(12, 10), Width = 248 };
            Utils.SetPlaceholder(txtSearch, Utils.T("Filter service, port, source, rich rule... (Ctrl+F)", "Lọc service, port, source, rich rule... (Ctrl+F)"));
            txtSearch.TextChanged += (_, _) => RenderZone();
            var btnClearSearch = new Button { Text = "×", Location = new Point(264, 9), Size = new Size(26, 24) };
            btnClearSearch.Click += (_, _) => { txtSearch.Clear(); txtSearch.Focus(); };
            Controls.Add(btnClearSearch);

            lblStatus = new Label
            {
                Location = new Point(300, 12),
                Size = new Size(728, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                TextAlign = ContentAlignment.MiddleRight,
                AutoEllipsis = true
            };

            var topBar = new FlowLayoutPanel
            {
                Location = new Point(12, 38),
                Size = new Size(1016, 38),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                WrapContents = true,
                Padding = new Padding(0)
            };
            Button MakeTopBtn(string text, EventHandler act, Image? img = null)
            {
                var b = new Button { Text = text, Height = 28, AutoSize = true, MinimumSize = new Size(84, 28) };
                if (img != null) { b.Image = img; b.TextImageRelation = TextImageRelation.ImageBeforeText; }
                b.Click += act;
                return b;
            }
            btnInstall = MakeTopBtn(Utils.T("Install firewalld", "Cài firewalld"), async (_, _) => await InstallFwdAsync());
            btnStart = MakeTopBtn(Utils.T("Start", "Bật dịch vụ"), async (_, _) => await StartFwdAsync(), AppIcons.ShieldGreenBitmap);
            btnStop = MakeTopBtn(Utils.T("Stop", "Dừng"), async (_, _) => await StopFwdAsync(), AppIcons.ShieldRedBitmap);
            btnEnableBoot = MakeTopBtn(Utils.T("Enable Boot", "Tự chạy khi boot"), async (_, _) => await RunSimpleAsync("systemctl enable firewalld"));
            btnDisableBoot = MakeTopBtn(Utils.T("Disable Boot", "Tắt tự chạy"), async (_, _) => await RunSimpleAsync("systemctl disable firewalld"));
            btnReload = MakeTopBtn(Utils.T("Reload (--reload)", "Reload (--reload)"), async (_, _) => await RunSimpleAsync("firewall-cmd --reload"));
            btnRuntimePerm = MakeTopBtn(Utils.T("Save Permanent", "Lưu Permanent"), async (_, _) => await RunSimpleAsync("firewall-cmd --runtime-to-permanent"));
            topBar.Controls.AddRange(new Control[] { btnInstall, btnStart, btnStop, btnEnableBoot, btnDisableBoot, btnReload, btnRuntimePerm });

            var pnlZone = new Panel { Location = new Point(12, 80), Size = new Size(1016, 34), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            pnlZone.Controls.Add(new Label { Text = Utils.T("Zone:", "Zone:"), Location = new Point(0, 7), AutoSize = true });
            cmbZone = new ComboBox { Location = new Point(46, 4), Width = 190, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbZone.SelectedIndexChanged += (_, _) => { if (!SuppressZoneEvents) RenderZone(); };
            btnSetDefZone = new Button { Text = Utils.T("Set Default Zone", "Đặt làm Default"), Location = new Point(242, 3), Size = new Size(134, 26) };
            btnSetDefZone.Click += async (_, _) => await SetDefaultZoneAsync();

            pnlZone.Controls.Add(new Label { Text = Utils.T("Target:", "Target:"), Location = new Point(392, 7), AutoSize = true });
            cmbTarget = new ComboBox { Location = new Point(448, 4), Width = 115, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbTarget.Items.AddRange(new object[] { "default", "ACCEPT", "DROP", "%%REJECT%%" });
            btnApplyTarget = new Button { Text = Utils.T("Set Target", "Đặt Target"), Location = new Point(569, 3), Size = new Size(92, 26) };
            btnApplyTarget.Click += async (_, _) => await SetTargetAsync();

            chkMasq = new CheckBox { Text = Utils.T("Masquerade (NAT)", "Masquerade (NAT)"), Location = new Point(678, 6), AutoSize = true };
            chkMasq.Click += async (_, _) => await ToggleMasqueradeAsync();
            pnlZone.Controls.AddRange(new Control[] { cmbZone, btnSetDefZone, cmbTarget, btnApplyTarget, chkMasq });

            Panel? pnlAgentWarn = null;
            int tabsTop = 120;
            if (agentInstalled)
            {
                Color warnBg = IsDark ? Color.FromArgb(95, 58, 16) : Color.FromArgb(255, 243, 205);
                Color warnFg = IsDark ? Color.FromArgb(255, 236, 195) : Color.FromArgb(120, 62, 0);
                pnlAgentWarn = new Panel { Location = new Point(12, 118), Size = new Size(1016, 26), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, BackColor = warnBg };
                pnlAgentWarn.Controls.Add(new Label
                {
                    Text = Utils.T("⚠ Notice: linuxfw is currently active on this host and taking over nftables. firewalld edits take effect after linuxfw is disabled/uninstalled.",
                                   "⚠ Lưu ý: linuxfw đang chạy và nắm quyền lọc nftables. Các quy tắc sửa trực tiếp trên firewalld chỉ có hiệu lực sau khi Tắt hoặc Gỡ linuxfw."),
                    Dock = DockStyle.Fill,
                    TextAlign = ContentAlignment.MiddleLeft,
                    Padding = new Padding(8, 0, 8, 0),
                    ForeColor = warnFg,
                    BackColor = warnBg,
                    AutoEllipsis = true
                });
                tabsTop = 150;
            }

            var tabs = new TabControl { Location = new Point(12, tabsTop), Size = new Size(1016, 584 - tabsTop), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };

            // Tab 1: Services & Ports
            var tpSvc = new TabPage(Utils.T("Services & Ports", "Dịch vụ & Cổng"));
            lvSvcPorts = MakeLv();
            lvSvcPorts.Columns.Add(Utils.T("Type", "Loại"), 110);
            lvSvcPorts.Columns.Add(Utils.T("Value (Service / Port)", "Tên Service / Cổng"), 260);
            lvSvcPorts.Columns.Add(Utils.T("Zone", "Zone"), 150);
            lvSvcPorts.Columns.Add(Utils.T("State", "Trạng thái"), 180);
            var ctxSvc = new ContextMenuStrip();
            ctxSvc.Items.Add(Utils.T("Copy Value", "Sao chép giá trị"), null, (_, _) => { if (lvSvcPorts.SelectedItems.Count == 1 && lvSvcPorts.SelectedItems[0].SubItems.Count > 1) Clipboard.SetText(lvSvcPorts.SelectedItems[0].SubItems[1].Text); });
            ctxSvc.Items.Add(Utils.T("Remove Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, async (_, _) => await RemoveSvcPortAsync());
            ctxSvc.Opening += (_, e) => { if (lvSvcPorts.SelectedItems.Count == 0) e.Cancel = true; };
            lvSvcPorts.ContextMenuStrip = ctxSvc;
            tpSvc.Controls.Add(BuildTab(lvSvcPorts, new[]
            {
                MakeBtn(Utils.T("Add Port...", "Mở Cổng..."), AppIcons.AddBitmap, async (_, _) => await AddPortAsync()),
                MakeBtn(Utils.T("Add Service...", "Mở Service..."), AppIcons.AddBitmap, async (_, _) => await AddServiceAsync()),
                MakeBtn(Utils.T("Remove Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, async (_, _) => await RemoveSvcPortAsync())
            }));

            // Tab 2: Sources & Interfaces
            var tpSrc = new TabPage(Utils.T("Sources & Interfaces", "Nguồn IP & Card mạng"));
            lvSrcIf = MakeLv();
            lvSrcIf.Columns.Add(Utils.T("Type", "Loại"), 120);
            lvSrcIf.Columns.Add(Utils.T("Address / Interface", "IP / CIDR / Card mạng"), 360);
            lvSrcIf.Columns.Add(Utils.T("Zone", "Zone"), 150);
            var ctxSrc = new ContextMenuStrip();
            ctxSrc.Items.Add(Utils.T("Copy IP / Interface", "Sao chép IP / Card mạng"), null, (_, _) => { if (lvSrcIf.SelectedItems.Count == 1 && lvSrcIf.SelectedItems[0].SubItems.Count > 1) Clipboard.SetText(lvSrcIf.SelectedItems[0].SubItems[1].Text); });
            ctxSrc.Items.Add(Utils.T("Remove Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, async (_, _) => await RemoveSrcIfAsync());
            ctxSrc.Opening += (_, e) => { if (lvSrcIf.SelectedItems.Count == 0) e.Cancel = true; };
            lvSrcIf.ContextMenuStrip = ctxSrc;
            tpSrc.Controls.Add(BuildTab(lvSrcIf, new[]
            {
                MakeBtn(Utils.T("Add Source IP/CIDR...", "Thêm IP / CIDR..."), AppIcons.AddBitmap, async (_, _) => await AddSourceOrIfaceAsync(true)),
                MakeBtn(Utils.T("Bind Interface...", "Gán Card mạng..."), AppIcons.AddBitmap, async (_, _) => await AddSourceOrIfaceAsync(false)),
                MakeBtn(Utils.T("Remove Selected", "Xóa đã chọn"), AppIcons.RemoveBitmap, async (_, _) => await RemoveSrcIfAsync())
            }));

            // Tab 3: Rich Rules
            var tpRich = new TabPage("Rich Rules");
            lvRich = MakeLv();
            lvRich.Columns.Add(Utils.T("Action", "Hành động"), 95);
            lvRich.Columns.Add(Utils.T("Rule Definition", "Nội dung Rich Rule"), 740);
            lvRich.Columns.Add(Utils.T("Zone", "Zone"), 130);
            var ctxRich = new ContextMenuStrip();
            ctxRich.Items.Add(Utils.T("Copy Rich Rule", "Sao chép Rich Rule"), null, (_, _) => { if (lvRich.SelectedItems.Count == 1 && lvRich.SelectedItems[0].Tag is string rr) Clipboard.SetText(rr); });
            ctxRich.Items.Add(Utils.T("Remove Selected", "Xóa Rich Rule chọn"), AppIcons.RemoveBitmap, async (_, _) => await RemoveRichAsync());
            ctxRich.Opening += (_, e) => { if (lvRich.SelectedItems.Count == 0) e.Cancel = true; };
            lvRich.ContextMenuStrip = ctxRich;
            tpRich.Controls.Add(BuildTab(lvRich, new[]
            {
                MakeBtn(Utils.T("Add Rich Rule...", "Thêm Rich Rule..."), AppIcons.AddBitmap, async (_, _) => await AddRichRuleAsync()),
                MakeBtn(Utils.T("Remove Selected", "Xóa Rich Rule chọn"), AppIcons.RemoveBitmap, async (_, _) => await RemoveRichAsync())
            }));

            // Tab 4: Raw
            var tpRaw = new TabPage(Utils.T("Raw (--list-all-zones)", "Chi tiết thô (--list-all-zones)"));
            txtRaw = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Font = new Font("Consolas", 9.25f) };
            tpRaw.Controls.Add(txtRaw);

            tabs.TabPages.AddRange(new[] { tpSvc, tpSrc, tpRich, tpRaw });

            int by = 592;
            btnRefresh = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(834, by), Size = new Size(92, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right, Image = AppIcons.RefreshBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnRefresh.Click += async (_, _) => await ReloadAsync();
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(934, by), Size = new Size(94, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { txtSearch, lblStatus, topBar, pnlZone, tabs, btnRefresh, btnClose });
            if (pnlAgentWarn != null) Controls.Add(pnlAgentWarn);
            this.KeyDown += async (_, e) =>
            {
                if (e.KeyCode == Keys.F5) { e.Handled = true; await ReloadAsync(); }
                else if (e.Control && e.KeyCode == Keys.F) { e.Handled = true; txtSearch.Focus(); txtSearch.SelectAll(); }
                else if (e.KeyCode == Keys.Delete)
                {
                    if (lvSvcPorts.Focused) { e.Handled = true; await RemoveSvcPortAsync(); }
                    else if (lvSrcIf.Focused) { e.Handled = true; await RemoveSrcIfAsync(); }
                    else if (lvRich.Focused) { e.Handled = true; await RemoveRichAsync(); }
                }
            };
            Utils.ApplyTheme(this, cfg, lvSvcPorts, lvSrcIf, lvRich);
            if (pnlAgentWarn != null)
            {
                Color warnBg = IsDark ? Color.FromArgb(95, 58, 16) : Color.FromArgb(255, 243, 205);
                Color warnFg = IsDark ? Color.FromArgb(255, 236, 195) : Color.FromArgb(120, 62, 0);
                pnlAgentWarn.BackColor = warnBg;
                if (pnlAgentWarn.Controls.Count > 0) { pnlAgentWarn.Controls[0].BackColor = warnBg; pnlAgentWarn.Controls[0].ForeColor = warnFg; }
            }
            _ = ReloadAsync();
        }

        private static ListView MakeLv()
        {
            var lv = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            Utils.SetDoubleBuffering(lv, true);
            ListViewSortHelper.Attach(lv);
            return lv;
        }

        private static Button MakeBtn(string text, Image? img, EventHandler act)
        {
            var b = new Button { Text = text, Height = 30, AutoSize = true, MinimumSize = new Size(95, 30) };
            if (img != null) { b.Image = img; b.TextImageRelation = TextImageRelation.ImageBeforeText; }
            b.Click += act;
            return b;
        }

        private static Panel BuildTab(ListView lv, Button[] btns)
        {
            var p = new Panel { Dock = DockStyle.Fill };
            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 42, Padding = new Padding(4), WrapContents = true };
            bar.Controls.AddRange(btns);
            p.Controls.Add(lv);
            p.Controls.Add(bar);
            return p;
        }

        private string SelectedZoneName
        {
            get
            {
                string raw = cmbZone.SelectedItem?.ToString() ?? Current.DefaultZone;
                int sp = raw.IndexOf(' ');
                return sp > 0 ? raw.Substring(0, sp).Trim() : raw.Trim();
            }
        }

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
            Busy = busy;
            if (IsDisposed) return;
            UseWaitCursor = busy;
            bool inst = Current.Installed;
            btnInstall.Enabled = !busy && Ssh.IsConnected && !inst;
            btnStart.Enabled = !busy && Ssh.IsConnected && inst && !Current.Running;
            btnStop.Enabled = !busy && Ssh.IsConnected && inst && Current.Running;
            btnEnableBoot.Enabled = !busy && Ssh.IsConnected && inst && !Current.EnabledAtBoot;
            btnDisableBoot.Enabled = !busy && Ssh.IsConnected && inst && Current.EnabledAtBoot;
            btnReload.Enabled = !busy && Ssh.IsConnected && inst && Current.Running;
            btnRuntimePerm.Enabled = !busy && Ssh.IsConnected && inst && Current.Running;
            btnSetDefZone.Enabled = btnApplyTarget.Enabled = chkMasq.Enabled = cmbZone.Enabled = !busy && Ssh.IsConnected && inst;
            btnRefresh.Enabled = !busy && Ssh.IsConnected;
        }

        private async Task ReloadAsync()
        {
            if (Busy || IsDisposed) return;
            if (!Ssh.IsConnected)
            {
                lblStatus.Text = Utils.T("Disconnected — connect SSH first.", "Chưa kết nối SSH.");
                SetBusy(false);
                return;
            }
            SetBusy(true);
            lblStatus.Text = Utils.T("Loading firewalld state...", "Đang đọc trạng thái firewalld...");
            try
            {
                var r = await Ssh.RunCommandAsync(StandaloneFirewallHelper.FirewalldProbeScript, asRoot: true, timeoutSec: 25);
                if (IsDisposed) return;
                string prevZone = SelectedZoneName;
                Current = StandaloneFirewallHelper.ParseFirewalldDetails(r.StdOut);

                if (!Current.Installed)
                {
                    lblStatus.Text = Utils.T("firewalld is NOT installed on this server — click 'Install firewalld' to install.", "firewalld chưa được cài trên máy chủ này — bấm 'Cài firewalld' để cài.");
                }
                else
                {
                    string takeOverWarn = AgentInstalled ? Utils.T(" | Note: linuxfw is currently running", " | Lưu ý: linuxfw đang chạy") : "";
                    lblStatus.Text = $"firewalld: {(Current.Running ? Utils.T("RUNNING", "ĐANG CHẠY") : Utils.T("STOPPED", "ĐANG DỪNG"))} | Boot: {(Current.EnabledAtBoot ? "Enabled" : "Disabled")} | Default: {Current.DefaultZone}{takeOverWarn}";
                }

                SuppressZoneEvents = true;
                cmbZone.Items.Clear();
                int selIdx = 0;
                for (int i = 0; i < Current.AllZones.Count; i++)
                {
                    string z = Current.AllZones[i];
                    var tags = new List<string>();
                    if (string.Equals(z, Current.DefaultZone, StringComparison.OrdinalIgnoreCase)) tags.Add("default");
                    if (Current.ActiveZones.Contains(z, StringComparer.OrdinalIgnoreCase)) tags.Add("active");
                    cmbZone.Items.Add(tags.Count > 0 ? $"{z} [{string.Join(",", tags)}]" : z);
                    if (string.Equals(z, prevZone, StringComparison.OrdinalIgnoreCase)) selIdx = i;
                    else if (string.IsNullOrEmpty(prevZone) && string.Equals(z, Current.DefaultZone, StringComparison.OrdinalIgnoreCase)) selIdx = i;
                }
                if (cmbZone.Items.Count > 0) cmbZone.SelectedIndex = selIdx;
                SuppressZoneEvents = false;

                txtRaw.Text = Current.RawAllZones.Replace("\r\n", "\n").Replace("\n", "\r\n");
                RenderZone();
            }
            catch (Exception ex) { if (!IsDisposed) lblStatus.Text = ex.Message; }
            finally { SetBusy(false); }
        }

        private void RenderZone()
        {
            if (IsDisposed) return;
            string zName = SelectedZoneName;
            Current.Zones.TryGetValue(zName, out var zd);
            zd ??= new FirewalldZoneDetails { Name = zName };

            cmbTarget.SelectedItem = zd.Target;
            if (cmbTarget.SelectedIndex < 0) cmbTarget.SelectedIndex = 0;
            chkMasq.Checked = zd.Masquerade;

            string q = txtSearch.Text.Trim();
            Color redBg = Utils.GetBlockedRowBackColor(IsDark);

            lvSvcPorts.BeginUpdate();
            lvSvcPorts.Items.Clear();
            foreach (string s in zd.Services)
            {
                if (q.Length > 0 && s.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                lvSvcPorts.Items.Add(new ListViewItem(new[] { "Service", s, zName, "Allowed" }) { Tag = ("SVC", s) });
            }
            foreach (string p in zd.Ports)
            {
                if (q.Length > 0 && p.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                lvSvcPorts.Items.Add(new ListViewItem(new[] { "Port", p, zName, "Allowed" }) { Tag = ("PORT", p) });
            }
            foreach (string fp in zd.ForwardPorts)
            {
                if (q.Length > 0 && fp.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                lvSvcPorts.Items.Add(new ListViewItem(new[] { "Forward-Port", fp, zName, "Forward" }) { Tag = ("FWD", fp) });
            }
            lvSvcPorts.EndUpdate();

            lvSrcIf.BeginUpdate();
            lvSrcIf.Items.Clear();
            foreach (string inf in zd.Interfaces)
            {
                if (q.Length > 0 && inf.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                lvSrcIf.Items.Add(new ListViewItem(new[] { "Interface", inf, zName }) { Tag = ("IF", inf) });
            }
            foreach (string src in zd.Sources)
            {
                if (q.Length > 0 && src.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                lvSrcIf.Items.Add(new ListViewItem(new[] { "Source", src, zName }) { Tag = ("SRC", src) });
            }
            lvSrcIf.EndUpdate();

            lvRich.BeginUpdate();
            lvRich.Items.Clear();
            foreach (string rr in zd.RichRules)
            {
                if (q.Length > 0 && rr.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0) continue;
                string act = (rr.Contains(" drop") || rr.Contains(" reject")) ? "DROP/REJECT" : "ACCEPT";
                var li = new ListViewItem(new[] { act, rr, zName }) { Tag = rr };
                if (act != "ACCEPT") li.BackColor = redBg;
                lvRich.Items.Add(li);
            }
            lvRich.EndUpdate();
        }

        private async Task InstallFwdAsync()
        {
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
            var cmds = NativeFirewallHelper.BuildInstallAndEnableCommands("firewalld", sshPort, enableAfterInstall: false);
            await RunSimpleAsync(string.Join(" && ", cmds), timeoutSec: 120);
        }

        private async Task StartFwdAsync()
        {
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
            var cmds = NativeFirewallHelper.BuildEnableCommands(hasUfw: false, hasFwd: true, sshPort);
            await RunSimpleAsync(string.Join(" && ", cmds));
        }

        private async Task StopFwdAsync()
        {
            if (MessageBox.Show(this, Utils.T("Stop firewalld service on this server?", "Dừng dịch vụ firewalld trên máy chủ này?"), "firewalld Manager", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;
            await RunSimpleAsync("systemctl stop firewalld");
        }

        private async Task SetDefaultZoneAsync()
        {
            if (!Current.Running)
            {
                await RunSimpleAsync($"firewall-offline-cmd --set-default-zone={NativeFirewallHelper.EscapeShArg(SelectedZoneName)}");
                return;
            }
            await RunSimpleAsync($"firewall-cmd --set-default-zone={NativeFirewallHelper.EscapeShArg(SelectedZoneName)}");
        }

        private async Task SetTargetAsync()
        {
            string t = cmbTarget.SelectedItem?.ToString() ?? "default";
            await RunSimpleAsync(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, $"--set-target={t}"));
        }

        private async Task ToggleMasqueradeAsync()
        {
            string flag = chkMasq.Checked ? "--add-masquerade" : "--remove-masquerade";
            await RunSimpleAsync(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, flag));
        }

        private async Task AddPortAsync()
        {
            string? val = PromptInput(Utils.T("Allow Port in firewalld", "Mở Cổng trong firewalld"), Utils.T("Enter port/proto (e.g. 8080/tcp or 8000-8010/udp):", "Nhập port/giao thức (vd: 8080/tcp hoặc 8000-8010/udp):"), "8080/tcp");
            if (string.IsNullOrWhiteSpace(val)) return;
            string[] parts = val!.Trim().Split('/');
            string port = parts[0].Trim().Replace(':', '-');
            string proto = parts.Length > 1 ? parts[1].Trim().ToLowerInvariant() : "tcp";
            if (!PortRuleHelper.IsValidPortSpec(port, allowStar: false) || (proto != "tcp" && proto != "udp" && proto != "sctp" && proto != "dccp"))
            {
                MessageBox.Show(this, Utils.T("Use format like 8080/tcp or 8000-8010/udp.", "Vui lòng nhập dạng 8080/tcp hoặc 8000-8010/udp."), "firewalld Manager", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            await RunSimpleAsync(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, $"--add-port={port}/{proto}"));
        }

        private async Task AddServiceAsync()
        {
            string? chosen = PromptServicePicker();
            if (string.IsNullOrWhiteSpace(chosen)) return;
            await RunSimpleAsync(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, $"--add-service={chosen!.Trim()}"));
        }

        private string? PromptServicePicker()
        {
            using var d = new Form { Text = Utils.T("Add firewalld Service", "Thêm firewalld Service"), Icon = AppIcons.ShieldBlue, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(380, 380) };
            var txt = new TextBox { Location = new Point(12, 12), Width = 356 };
            Utils.SetPlaceholder(txt, Utils.T("Filter or type service name (ssh, http, https...)", "Lọc hoặc nhập tên service (ssh, http, https...)"));
            var lb = new ListBox { Location = new Point(12, 42), Size = new Size(356, 280) };
            void Fill()
            {
                string q = txt.Text.Trim();
                lb.BeginUpdate(); lb.Items.Clear();
                foreach (string sv in Current.AvailableServices)
                    if (q.Length == 0 || sv.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) lb.Items.Add(sv);
                lb.EndUpdate();
            }
            txt.TextChanged += (_, _) => Fill();
            Fill();
            var ok = new Button { Text = Utils.T("Add", "Thêm"), DialogResult = DialogResult.OK, Location = new Point(194, 336), Size = new Size(84, 30) };
            var can = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(284, 336), Size = new Size(84, 30) };
            lb.DoubleClick += (_, _) => { if (lb.SelectedItem != null) { d.DialogResult = DialogResult.OK; d.Close(); } };
            d.AcceptButton = ok; d.CancelButton = can;
            d.Controls.AddRange(new Control[] { txt, lb, ok, can });
            Utils.ApplyTheme(d, Config);
            if (d.ShowDialog(this) != DialogResult.OK) return null;
            return lb.SelectedItem?.ToString() ?? txt.Text.Trim();
        }

        private async Task RemoveSvcPortAsync()
        {
            if (lvSvcPorts.SelectedItems.Count == 0) return;
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
            var cmds = new List<string>();
            foreach (ListViewItem li in lvSvcPorts.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string> t)
                {
                    bool maybeSsh = (t.Item1 == "SVC" && string.Equals(t.Item2, "ssh", StringComparison.OrdinalIgnoreCase))
                        || (t.Item1 == "PORT" && (LinuxRuleDiagnostics.MatchesPortSpec(sshPort, t.Item2.Split('/')[0]) || LinuxRuleDiagnostics.MatchesPortSpec(22, t.Item2.Split('/')[0])));
                    if (maybeSsh && MessageBox.Show(this,
                        Utils.T($"WARNING: '{t.Item2}' may provide SSH access on port {sshPort}. Removing it can lock you out!\n\nContinue?",
                                $"CẢNH BÁO: Mục '{t.Item2}' có thể đang mở cổng SSH ({sshPort}). Xóa mất quyền SSH sẽ mất kết nối ngay!\n\nVẫn xóa?"),
                        "firewalld Manager", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    {
                        return;
                    }
                    string flag = t.Item1 switch
                    {
                        "SVC" => $"--remove-service={t.Item2}",
                        "PORT" => $"--remove-port={t.Item2}",
                        _ => $"--remove-forward-port={t.Item2}"
                    };
                    cmds.Add(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, flag, reloadIfRunning: false));
                }
            }
            if (cmds.Count == 0) return;
            if (Current.Running) cmds.Add("firewall-cmd --reload");
            await RunSimpleAsync(string.Join(" && ", cmds));
        }

        private async Task AddSourceOrIfaceAsync(bool isSource)
        {
            string? val = PromptInput(
                isSource ? Utils.T("Add Source IP / CIDR", "Thêm IP / CIDR nguồn") : Utils.T("Bind Network Interface", "Gán Card mạng vào Zone"),
                isSource ? Utils.T("Enter IP or CIDR (e.g. 192.168.1.0/24):", "Nhập IP hoặc dải CIDR (vd: 192.168.1.0/24):") : Utils.T("Enter interface name (e.g. eth0, ens18):", "Nhập tên card mạng (vd: eth0, ens18):"),
                "");
            if (string.IsNullOrWhiteSpace(val)) return;
            string flag = isSource ? $"--add-source={val!.Trim()}" : $"--add-interface={val!.Trim()}";
            await RunSimpleAsync(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, flag));
        }

        private async Task RemoveSrcIfAsync()
        {
            if (lvSrcIf.SelectedItems.Count == 0) return;
            var cmds = new List<string>();
            foreach (ListViewItem li in lvSrcIf.SelectedItems)
            {
                if (li.Tag is ValueTuple<string, string> t)
                {
                    string flag = t.Item1 == "IF" ? $"--remove-interface={t.Item2}" : $"--remove-source={t.Item2}";
                    cmds.Add(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, flag, reloadIfRunning: false));
                }
            }
            if (cmds.Count == 0) return;
            if (Current.Running) cmds.Add("firewall-cmd --reload");
            await RunSimpleAsync(string.Join(" && ", cmds));
        }

        private async Task AddRichRuleAsync()
        {
            using var dlg = new FirewalldRichRuleDialog(Config);
            if (dlg.ShowDialog(this) != DialogResult.OK || string.IsNullOrEmpty(dlg.RichRuleText)) return;
            await RunSimpleAsync(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, $"--add-rich-rule={dlg.RichRuleText}"));
        }

        private async Task RemoveRichAsync()
        {
            if (lvRich.SelectedItems.Count == 0) return;
            var cmds = new List<string>();
            foreach (ListViewItem li in lvRich.SelectedItems)
                if (li.Tag is string rr && !string.IsNullOrEmpty(rr))
                    cmds.Add(StandaloneFirewallHelper.BuildFwdZoneOpCommand(Current.Running, SelectedZoneName, $"--remove-rich-rule={rr}", reloadIfRunning: false));
            if (cmds.Count == 0) return;
            if (Current.Running) cmds.Add("firewall-cmd --reload");
            await RunSimpleAsync(string.Join(" && ", cmds));
        }

        private async Task RunSimpleAsync(string cmd, int timeoutSec = 35)
        {
            if (Busy || !Ssh.IsConnected || IsDisposed) return;
            SetBusy(true);
            try
            {
                var r = await Ssh.RunCommandAsync(cmd, asRoot: true, timeoutSec: timeoutSec);
                if (!r.Success)
                    throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "firewalld Manager", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally
            {
                Busy = false;
                if (!IsDisposed) await ReloadAsync();
            }
        }

        private string? PromptInput(string title, string label, string defVal)
        {
            using var f = new Form { Text = title, Icon = AppIcons.ShieldBlue, FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false, StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(430, 134) };
            f.Controls.Add(new Label { Text = label, Location = new Point(12, 12), Size = new Size(406, 20), AutoEllipsis = true });
            var tb = new TextBox { Location = new Point(12, 38), Width = 406, Text = defVal };
            var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Location = new Point(250, 86), Size = new Size(80, 28) };
            var can = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(338, 86), Size = new Size(80, 28) };
            f.AcceptButton = ok; f.CancelButton = can;
            f.Controls.AddRange(new Control[] { tb, ok, can });
            Utils.ApplyTheme(f, Config);
            return f.ShowDialog(this) == DialogResult.OK ? tb.Text : null;
        }
    }
}
