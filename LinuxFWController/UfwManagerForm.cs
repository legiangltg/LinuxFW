using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class UfwRuleEditorDialog : Form
    {
        private readonly ComboBox cmbAction, cmbDir, cmbProto;
        private readonly TextBox txtFrom, txtTo, txtPort, txtIface, txtComment;
        public string ResultCommand { get; private set; } = string.Empty;

        public UfwRuleEditorDialog(AppConfig cfg)
        {
            this.Text = Utils.T("Add UFW Firewall Rule", "Thêm quy tắc UFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(520, 320);

            int y = 14;
            Controls.Add(new Label { Text = Utils.T("Action / Direction:", "Hành động / Hướng:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbAction = new ComboBox { Location = new Point(155, y), Width = 120, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAction.Items.AddRange(new object[] { "allow", "deny", "reject", "limit" });
            cmbAction.SelectedIndex = 0;

            cmbDir = new ComboBox { Location = new Point(282, y), Width = 222, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDir.Items.AddRange(new object[]
            {
                Utils.T("in (Inbound to host)", "in (Chiều Vào máy chủ)"),
                Utils.T("out (Outbound from host)", "out (Chiều Ra từ máy chủ)"),
                Utils.T("route (Forward / Docker container)", "route (Forward / Docker container)")
            });
            cmbDir.SelectedIndex = 0;
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Port / App Profile:", "Cổng / Tên App UFW:"), Location = new Point(14, y + 3), AutoSize = true });
            txtPort = new TextBox { Location = new Point(155, y), Width = 220 };
            Utils.SetPlaceholder(txtPort, "80, 8000:8010, OpenSSH...");
            cmbProto = new ComboBox { Location = new Point(382, y), Width = 122, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { "tcp", "udp", "any" });
            cmbProto.SelectedIndex = 0;
            y += 32;

            Controls.Add(new Label { Text = Utils.T("From IP / CIDR:", "Từ IP / CIDR:"), Location = new Point(14, y + 3), AutoSize = true });
            txtFrom = new TextBox { Location = new Point(155, y), Width = 349 };
            Utils.SetPlaceholder(txtFrom, Utils.T("any (or 192.168.1.0/24, 203.0.113.5)", "any (hoặc 192.168.1.0/24, 203.0.113.5)"));
            y += 32;

            Controls.Add(new Label { Text = Utils.T("To IP / CIDR:", "Đến IP / CIDR:"), Location = new Point(14, y + 3), AutoSize = true });
            txtTo = new TextBox { Location = new Point(155, y), Width = 349 };
            Utils.SetPlaceholder(txtTo, Utils.T("any (use Container IP for route rules)", "any (hoặc IP container với luật route)"));
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Interface (optional):", "Card mạng (tùy chọn):"), Location = new Point(14, y + 3), AutoSize = true });
            txtIface = new TextBox { Location = new Point(155, y), Width = 349 };
            Utils.SetPlaceholder(txtIface, "eth0, ens18...");
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Comment (optional):", "Ghi chú (tùy chọn):"), Location = new Point(14, y + 3), AutoSize = true });
            txtComment = new TextBox { Location = new Point(155, y), Width = 349 };
            y += 40;

            var lblTip = new Label
            {
                Text = Utils.T("Tip: For Docker published ports under UFW, use 'route' + To IP (or container port).", "Mẹo: Để chặn/mở port Docker trên UFW, chọn hướng 'route' thay cho 'in'."),
                Location = new Point(14, y),
                Size = new Size(490, 20),
                AutoEllipsis = true
            };
            y += 28;

            var btnOk = new Button { Text = Utils.T("Add Rule", "Thêm quy tắc"), Location = new Point(312, y), Size = new Size(94, 30) };
            btnOk.Click += (_, _) => OnSave();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(412, y), Size = new Size(92, 30) };
            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;

            Controls.AddRange(new Control[] { cmbAction, cmbDir, txtPort, cmbProto, txtFrom, txtTo, txtIface, txtComment, lblTip, btnOk, btnCancel });
            Utils.ApplyTheme(this, cfg);
        }

        private void OnSave()
        {
            string dir = cmbDir.SelectedIndex switch { 1 => "out", 2 => "route", _ => "in" };
            string act = cmbAction.SelectedItem?.ToString() ?? "allow";
            string proto = cmbProto.SelectedItem?.ToString() ?? "any";
            string port = txtPort.Text.Trim();
            string from = txtFrom.Text.Trim();
            string to = txtTo.Text.Trim();

            if (string.IsNullOrEmpty(port) && string.IsNullOrEmpty(from) && string.IsNullOrEmpty(to) && string.IsNullOrEmpty(txtIface.Text.Trim()))
            {
                MessageBox.Show(this, Utils.T("Specify at least a port/app, IP address, or interface.", "Vui lòng nhập ít nhất cổng/tên app, IP hoặc card mạng."), "UFW Manager", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (port.Length > 0 && PortRuleHelper.IsValidPortSpec(port.Replace(':', '-'), allowStar: false))
            {
                ResultCommand = StandaloneFirewallHelper.BuildUfwAddCommand(act, dir, proto, from, to, port, txtIface.Text, txtComment.Text);
            }
            else if (!string.IsNullOrEmpty(port) && string.IsNullOrEmpty(from) && string.IsNullOrEmpty(to))
            {
                // Named UFW application profile like OpenSSH or Nginx Full
                var args = new List<string>();
                if (dir == "route") args.Add("route");
                args.Add(act);
                args.Add(port);
                if (!string.IsNullOrWhiteSpace(txtComment.Text)) { args.Add("comment"); args.Add(txtComment.Text.Trim()); }
                ResultCommand = "ufw " + string.Join(" ", args.Select(NativeFirewallHelper.EscapeShArg));
            }
            else
            {
                ResultCommand = StandaloneFirewallHelper.BuildUfwAddCommand(act, dir, proto, from, to, port, txtIface.Text, txtComment.Text);
            }
            DialogResult = DialogResult.OK;
            Close();
        }
    }

    internal sealed class UfwManagerForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly bool AgentInstalled, IsDark;
        private readonly Label lblStatus;
        private readonly TextBox txtSearch, txtRaw;
        private readonly ComboBox cmbDefIn, cmbDefOut, cmbDefRoute, cmbDirFilter;
        private readonly Button btnInstall, btnEnable, btnDisable, btnReloadUfw, btnReset, btnApplyDef, btnAddRule, btnDelRule, btnRefresh;
        private readonly ListView lvRules;
        private UfwStateSnapshot Current = new();
        private bool Busy;

        public UfwManagerForm(AppConfig cfg, SshLinuxFwClient ssh, bool agentInstalled)
        {
            Config = cfg;
            Ssh = ssh;
            AgentInstalled = agentInstalled;
            IsDark = Utils.IsDarkModeActive(cfg);

            this.Text = Utils.T("UFW Firewall Manager (Standalone)", "Quản lý UFW (Uncomplicated Firewall)");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1020, 620);
            this.MinimumSize = new Size(860, 520);
            this.KeyPreview = true;

            txtSearch = new TextBox { Location = new Point(12, 10), Width = 215 };
            Utils.SetPlaceholder(txtSearch, Utils.T("Filter port, IP, action, comment... (Ctrl+F)", "Lọc cổng, IP, hành động, ghi chú... (Ctrl+F)"));
            txtSearch.TextChanged += (_, _) => RenderRules();
            var btnClearSearch = new Button { Text = "×", Location = new Point(231, 9), Size = new Size(26, 24) };
            btnClearSearch.Click += (_, _) => { txtSearch.Clear(); txtSearch.Focus(); };
            Controls.Add(btnClearSearch);

            cmbDirFilter = new ComboBox { Location = new Point(265, 9), Width = 172, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDirFilter.Items.AddRange(new object[]
            {
                Utils.T("All Directions", "Tất cả chiều"),
                Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)"),
                Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)"),
                Utils.T("⇄ Route / Docker (FWD)", "⇄ Route / Docker (FWD)")
            });
            cmbDirFilter.SelectedIndex = 0;
            cmbDirFilter.SelectedIndexChanged += (_, _) => RenderRules();

            lblStatus = new Label
            {
                Location = new Point(445, 12),
                Size = new Size(563, 20),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                TextAlign = ContentAlignment.MiddleRight,
                AutoEllipsis = true
            };

            var topBar = new FlowLayoutPanel
            {
                Location = new Point(12, 38),
                Size = new Size(996, 38),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
                WrapContents = true,
                Padding = new Padding(0)
            };
            Button MakeTopBtn(string text, EventHandler act, Image? img = null)
            {
                var b = new Button { Text = text, Height = 28, AutoSize = true, MinimumSize = new Size(90, 28) };
                if (img != null) { b.Image = img; b.TextImageRelation = TextImageRelation.ImageBeforeText; }
                b.Click += act;
                return b;
            }
            btnInstall = MakeTopBtn(Utils.T("Install UFW", "Cài UFW"), async (_, _) => await InstallUfwAsync());
            btnEnable = MakeTopBtn(Utils.T("Enable UFW", "Bật UFW"), async (_, _) => await SetEnabledAsync(true), AppIcons.ShieldGreenBitmap);
            btnDisable = MakeTopBtn(Utils.T("Disable UFW", "Tắt UFW"), async (_, _) => await SetEnabledAsync(false), AppIcons.ShieldRedBitmap);
            btnReloadUfw = MakeTopBtn(Utils.T("Reload", "Tải lại luật"), async (_, _) => await RunUfwCmdAsync("ufw reload"));
            btnReset = MakeTopBtn(Utils.T("Reset UFW...", "Reset UFW..."), async (_, _) => await ResetUfwAsync());
            topBar.Controls.AddRange(new Control[] { btnInstall, btnEnable, btnDisable, btnReloadUfw, btnReset });

            var pnlDef = new Panel { Location = new Point(12, 80), Size = new Size(996, 34), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right };
            pnlDef.Controls.Add(new Label { Text = Utils.T("Default Policies -> In:", "Mặc định -> Chiều Vào:"), Location = new Point(0, 7), AutoSize = true });
            cmbDefIn = new ComboBox { Location = new Point(155, 4), Width = 92, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDefIn.Items.AddRange(new object[] { "deny", "allow", "reject" });
            pnlDef.Controls.Add(new Label { Text = Utils.T("Out:", "Chiều Ra:"), Location = new Point(258, 7), AutoSize = true });
            cmbDefOut = new ComboBox { Location = new Point(322, 4), Width = 92, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDefOut.Items.AddRange(new object[] { "allow", "deny", "reject" });
            pnlDef.Controls.Add(new Label { Text = Utils.T("Routed (Forward):", "Routed (Forward):"), Location = new Point(425, 7), AutoSize = true });
            cmbDefRoute = new ComboBox { Location = new Point(542, 4), Width = 96, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDefRoute.Items.AddRange(new object[] { "disabled", "allow", "deny", "reject" });
            btnApplyDef = new Button { Text = Utils.T("Apply Defaults", "Áp dụng mặc định"), Location = new Point(648, 3), Size = new Size(140, 26) };
            btnApplyDef.Click += async (_, _) => await ApplyDefaultPolicyAsync();
            pnlDef.Controls.AddRange(new Control[] { cmbDefIn, cmbDefOut, cmbDefRoute, btnApplyDef });

            Panel? pnlAgentWarn = null;
            int tabsTop = 120;
            if (agentInstalled)
            {
                Color warnBg = IsDark ? Color.FromArgb(95, 58, 16) : Color.FromArgb(255, 243, 205);
                Color warnFg = IsDark ? Color.FromArgb(255, 236, 195) : Color.FromArgb(120, 62, 0);
                pnlAgentWarn = new Panel { Location = new Point(12, 118), Size = new Size(996, 26), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, BackColor = warnBg };
                pnlAgentWarn.Controls.Add(new Label
                {
                    Text = Utils.T("⚠ Notice: linuxfw is currently active on this host and taking over nftables. UFW edits take effect after linuxfw is disabled/uninstalled.",
                                   "⚠ Lưu ý: linuxfw đang chạy và nắm quyền lọc nftables. Các quy tắc sửa trực tiếp trên UFW chỉ có hiệu lực sau khi Tắt hoặc Gỡ linuxfw."),
                    Dock = DockStyle.Fill,
                    TextAlign = ContentAlignment.MiddleLeft,
                    Padding = new Padding(8, 0, 8, 0),
                    ForeColor = warnFg,
                    BackColor = warnBg,
                    AutoEllipsis = true
                });
                tabsTop = 150;
            }

            var tabs = new TabControl { Location = new Point(12, tabsTop), Size = new Size(996, 564 - tabsTop), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            var tpRules = new TabPage(Utils.T("UFW Rules", "Danh sách Quy tắc UFW"));
            var tpRaw = new TabPage(Utils.T("Raw Status / Added", "Chi tiết thô (status verbose)"));

            lvRules = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                MultiSelect = true
            };
            Utils.SetDoubleBuffering(lvRules, true);
            ListViewSortHelper.Attach(lvRules, col => col == 0 ? SortColumnKind.Numeric : SortColumnKind.Text);
            lvRules.Columns.Add("#", 48);
            lvRules.Columns.Add(Utils.T("To / Port / App", "Đích / Cổng / App"), 215);
            lvRules.Columns.Add(Utils.T("Action", "Hành động"), 92);
            lvRules.Columns.Add(Utils.T("Dir", "Chiều"), 72);
            lvRules.Columns.Add(Utils.T("From / Source", "Nguồn"), 215);
            lvRules.Columns.Add("IPv", 54);
            lvRules.Columns.Add(Utils.T("Comment / Raw", "Ghi chú / Lệnh gốc"), 275);
            var ctxUfw = new ContextMenuStrip();
            ctxUfw.Items.Add(Utils.T("Copy Rule Command", "Sao chép lệnh gốc"), null, (_, _) => { if (lvRules.SelectedItems.Count == 1 && lvRules.SelectedItems[0].Tag is UfwRuleEntry r && !string.IsNullOrEmpty(r.RawLine)) Clipboard.SetText(r.RawLine); });
            ctxUfw.Items.Add(Utils.T("Copy To / Port", "Sao chép Đích / Cổng"), null, (_, _) => { if (lvRules.SelectedItems.Count == 1 && lvRules.SelectedItems[0].Tag is UfwRuleEntry r && !string.IsNullOrEmpty(r.To)) Clipboard.SetText(r.To); });
            ctxUfw.Items.Add(Utils.T("Copy From / Source IP", "Sao chép IP nguồn"), null, (_, _) => { if (lvRules.SelectedItems.Count == 1 && lvRules.SelectedItems[0].Tag is UfwRuleEntry r && !string.IsNullOrEmpty(r.From)) Clipboard.SetText(r.From); });
            ctxUfw.Items.Add(new ToolStripSeparator());
            ctxUfw.Items.Add(Utils.T("Delete Selected", "Xóa quy tắc chọn"), AppIcons.RemoveBitmap, async (_, _) => await DeleteSelectedAsync());
            ctxUfw.Opening += (_, e) => { if (lvRules.SelectedItems.Count == 0) e.Cancel = true; };
            lvRules.ContextMenuStrip = ctxUfw;
            tpRules.Controls.Add(lvRules);

            txtRaw = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Font = new Font("Consolas", 9.25f) };
            tpRaw.Controls.Add(txtRaw);
            tabs.TabPages.AddRange(new[] { tpRules, tpRaw });

            int by = 576;
            btnAddRule = new Button { Text = Utils.T("Add Rule...", "Thêm quy tắc..."), Location = new Point(12, by), Size = new Size(138, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnAddRule.Click += async (_, _) => await AddRuleAsync();
            btnDelRule = new Button { Text = Utils.T("Delete Selected", "Xóa quy tắc chọn"), Location = new Point(158, by), Size = new Size(156, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnDelRule.Click += async (_, _) => await DeleteSelectedAsync();

            var leg = Utils.CreateLegendStrip(IsDark, (Utils.GetBlockedRowBackColor(IsDark), "DENY/REJECT"), (Utils.GetLimitRowBackColor(IsDark), "LIMIT"), (IsDark ? Color.FromArgb(30, 30, 30) : SystemColors.Window, "ALLOW"));
            leg.Location = new Point(328, by + 8);
            leg.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;

            btnRefresh = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(814, by), Size = new Size(92, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right, Image = AppIcons.RefreshBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnRefresh.Click += async (_, _) => await ReloadAsync();
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(914, by), Size = new Size(94, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            Controls.AddRange(new Control[] { txtSearch, cmbDirFilter, lblStatus, topBar, pnlDef, tabs, btnAddRule, btnDelRule, leg, btnRefresh, btnClose });
            if (pnlAgentWarn != null) Controls.Add(pnlAgentWarn);
            this.KeyDown += async (_, e) =>
            {
                if (e.KeyCode == Keys.F5) { e.Handled = true; await ReloadAsync(); }
                else if (e.Control && e.KeyCode == Keys.F) { e.Handled = true; txtSearch.Focus(); txtSearch.SelectAll(); }
                else if (e.KeyCode == Keys.Delete && lvRules.Focused && lvRules.SelectedItems.Count > 0) { e.Handled = true; await DeleteSelectedAsync(); }
            };
            Utils.ApplyTheme(this, cfg, lvRules);
            if (pnlAgentWarn != null)
            {
                Color warnBg = IsDark ? Color.FromArgb(95, 58, 16) : Color.FromArgb(255, 243, 205);
                Color warnFg = IsDark ? Color.FromArgb(255, 236, 195) : Color.FromArgb(120, 62, 0);
                pnlAgentWarn.BackColor = warnBg;
                if (pnlAgentWarn.Controls.Count > 0) { pnlAgentWarn.Controls[0].BackColor = warnBg; pnlAgentWarn.Controls[0].ForeColor = warnFg; }
            }
            _ = ReloadAsync();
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
            bool hasUfw = Current.Installed;
            btnInstall.Enabled = !busy && Ssh.IsConnected && !hasUfw;
            btnEnable.Enabled = !busy && Ssh.IsConnected && hasUfw && !Current.Active;
            btnDisable.Enabled = !busy && Ssh.IsConnected && hasUfw && Current.Active;
            btnReloadUfw.Enabled = !busy && Ssh.IsConnected && hasUfw && Current.Active;
            btnReset.Enabled = !busy && Ssh.IsConnected && hasUfw;
            btnApplyDef.Enabled = !busy && Ssh.IsConnected && hasUfw;
            btnAddRule.Enabled = !busy && Ssh.IsConnected && hasUfw;
            btnDelRule.Enabled = !busy && Ssh.IsConnected && hasUfw;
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
            lblStatus.Text = Utils.T("Loading UFW state...", "Đang đọc trạng thái UFW...");
            try
            {
                var r = await Ssh.RunCommandAsync(StandaloneFirewallHelper.UfwProbeScript, asRoot: true, timeoutSec: 20);
                if (IsDisposed) return;
                Current = StandaloneFirewallHelper.ParseUfwDetails(r.StdOut);
                if (!Current.Installed)
                {
                    lblStatus.Text = Utils.T("UFW is NOT installed on this server — click 'Install UFW' to install.", "UFW chưa được cài trên máy chủ này — bấm 'Cài UFW' để cài.");
                }
                else
                {
                    string takeOverWarn = AgentInstalled ? Utils.T(" | Note: linuxfw is currently running", " | Lưu ý: linuxfw đang chạy") : "";
                    lblStatus.Text = $"UFW: {(Current.Active ? Utils.T("ACTIVE", "ĐANG BẬT") : Utils.T("INACTIVE", "ĐANG TẮT"))} | Default: In={Current.DefaultIncoming}, Out={Current.DefaultOutgoing}, Route={Current.DefaultRouted} | {Current.Rules.Count} rules{takeOverWarn}";
                }
                cmbDefIn.SelectedItem = Current.DefaultIncoming;
                cmbDefOut.SelectedItem = Current.DefaultOutgoing;
                cmbDefRoute.SelectedItem = Current.DefaultRouted;
                txtRaw.Text = (Current.RawVerbose + "\r\n\r\n=== ufw show added ===\r\n" + Current.RawAdded).Replace("\r\n", "\n").Replace("\n", "\r\n");
                RenderRules();
            }
            catch (Exception ex) { if (!IsDisposed) lblStatus.Text = ex.Message; }
            finally { SetBusy(false); }
        }

        private void RenderRules()
        {
            if (IsDisposed) return;
            string q = txtSearch.Text.Trim();
            Color redBg = Utils.GetBlockedRowBackColor(IsDark);
            Color limBg = Utils.GetLimitRowBackColor(IsDark);
            lvRules.BeginUpdate();
            lvRules.Items.Clear();
            foreach (var r in Current.Rules)
            {
                string dirRaw = (r.Direction ?? "").Trim().ToUpperInvariant();
                if (cmbDirFilter.SelectedIndex == 1 && dirRaw != "IN") continue;
                if (cmbDirFilter.SelectedIndex == 2 && dirRaw != "OUT") continue;
                if (cmbDirFilter.SelectedIndex == 3 && dirRaw != "FWD") continue;
                string commentTxt = string.IsNullOrEmpty(r.Comment) ? r.RawLine : r.Comment;
                if (q.Length > 0
                    && r.To.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && r.From.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && r.Action.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && r.Direction.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && commentTxt.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                string dirDisplay = dirRaw switch { "OUT" => "⬆ OUT", "FWD" => "⇄ FWD", _ => "⬇ IN" };
                var li = new ListViewItem(new[]
                {
                    r.RuleNumber > 0 ? r.RuleNumber.ToString() : "-",
                    r.To,
                    r.Action,
                    dirDisplay,
                    r.From,
                    r.IsV6 ? "IPv6" : "IPv4",
                    commentTxt
                }) { Tag = r };
                if (r.Action == "DENY" || r.Action == "REJECT") li.BackColor = redBg;
                else if (r.Action == "LIMIT") li.BackColor = limBg;
                lvRules.Items.Add(li);
            }
            lvRules.EndUpdate();
        }

        private async Task InstallUfwAsync()
        {
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
            var cmds = NativeFirewallHelper.BuildInstallAndEnableCommands("ufw", sshPort, enableAfterInstall: false);
            await RunUfwCmdAsync(string.Join(" && ", cmds), timeoutSec: 120);
        }

        private async Task SetEnabledAsync(bool enable)
        {
            if (enable)
            {
                int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
                var cmds = NativeFirewallHelper.BuildEnableCommands(hasUfw: true, hasFwd: false, sshPort);
                await RunUfwCmdAsync(string.Join(" && ", cmds));
            }
            else
            {
                if (MessageBox.Show(this, Utils.T("Disable UFW on this server?", "Tắt tường lửa UFW trên máy chủ này?"), "UFW Manager", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                    return;
                await RunUfwCmdAsync("ufw disable");
            }
        }

        private async Task ResetUfwAsync()
        {
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
            var res = MessageBox.Show(this,
                Utils.T($"Reset ALL UFW rules to factory defaults?\n\nSSH port {sshPort}/tcp will be automatically re-allowed afterward, and UFW will remain disabled until re-enabled.",
                        $"Xóa toàn bộ quy tắc UFW về mặc định?\n\nHệ thống sẽ tự thêm lại quy tắc mở SSH port {sshPort}/tcp để tránh mất kết nối."),
                "UFW Manager", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (res != DialogResult.Yes) return;
            await RunUfwCmdAsync($"ufw --force reset && ufw allow {sshPort}/tcp");
        }

        private async Task ApplyDefaultPolicyAsync()
        {
            string inc = cmbDefIn.SelectedItem?.ToString() ?? "deny";
            string outp = cmbDefOut.SelectedItem?.ToString() ?? "allow";
            string rt = cmbDefRoute.SelectedItem?.ToString() ?? "disabled";
            await RunUfwCmdAsync(StandaloneFirewallHelper.BuildUfwDefaultPolicyCommand(inc, outp, rt));
        }

        private async Task AddRuleAsync()
        {
            using var dlg = new UfwRuleEditorDialog(Config);
            if (dlg.ShowDialog(this) != DialogResult.OK || string.IsNullOrEmpty(dlg.ResultCommand)) return;
            await RunUfwCmdAsync(dlg.ResultCommand);
        }

        private async Task DeleteSelectedAsync()
        {
            if (lvRules.SelectedItems.Count == 0) return;
            int sshPort = Config.GetActiveHost()?.ProtectedSshPort ?? 22;
            var selected = new List<UfwRuleEntry>();
            foreach (ListViewItem li in lvRules.SelectedItems)
                if (li.Tag is UfwRuleEntry r) selected.Add(r);
            if (selected.Count == 0) return;

            bool touchesSsh = selected.Any(r =>
                r.Action == "ALLOW" &&
                (LinuxRuleDiagnostics.MatchesPortSpec(sshPort, r.To.Split('/')[0])
                 || LinuxRuleDiagnostics.MatchesPortSpec(22, r.To.Split('/')[0])
                 || r.To.IndexOf("OpenSSH", StringComparison.OrdinalIgnoreCase) >= 0));

            if (touchesSsh && MessageBox.Show(this,
                Utils.T($"WARNING: You selected a rule allowing SSH (port {sshPort}). Deleting it while UFW is active may lock you out!\n\nContinue?",
                        $"CẢNH BÁO: Bạn đang xóa quy tắc mở SSH (cổng {sshPort}). Xóa nhầm khi UFW đang bật có thể làm mất kết nối SSH!\n\nTiếp tục xóa?"),
                "UFW Manager", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            {
                return;
            }

            var nums = selected.Where(r => r.RuleNumber > 0).Select(r => r.RuleNumber).ToList();
            if (nums.Count > 0)
            {
                var cmds = StandaloneFirewallHelper.BuildUfwDeleteByNumbersCommands(nums);
                await RunUfwCmdAsync(string.Join(" && ", cmds));
                return;
            }

            // Fallback when UFW is inactive (ufw status numbered has no rule numbers)
            var delCmds = new List<string>();
            foreach (var r in selected)
            {
                if (r.RawLine.StartsWith("ufw ", StringComparison.Ordinal))
                    delCmds.Add($"ufw --force delete {NativeFirewallHelper.EscapeRawShellArgs(r.RawLine.Substring(4))}");
            }
            if (delCmds.Count == 0)
            {
                MessageBox.Show(this, Utils.T("Enable UFW first to delete numbered rules.", "Hãy bật UFW hoặc chọn dòng có lệnh gốc hợp lệ để xóa."), "UFW Manager", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            await RunUfwCmdAsync(string.Join(" && ", delCmds));
        }

        private async Task RunUfwCmdAsync(string cmd, int timeoutSec = 35)
        {
            if (Busy || !Ssh.IsConnected || IsDisposed) return;
            SetBusy(true);
            try
            {
                var r = await Ssh.RunCommandAsync(cmd, asRoot: true, timeoutSec: timeoutSec);
                if (!r.Success)
                    throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "UFW Manager", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally
            {
                Busy = false;
                if (!IsDisposed) await ReloadAsync();
            }
        }
    }
}
