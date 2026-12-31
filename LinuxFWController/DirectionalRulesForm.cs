using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class DirectionalRulesForm : Form
    {
        private readonly MainForm HostCtrl;
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly string Direction; // "In" | "Out"
        private readonly bool IsIn;
        private readonly bool IsDark;

        private readonly Label lblBanner, lblStatus, lblCount;
        private readonly TextBox txtSearch;
        private readonly ComboBox cmbActionFilter, cmbCondFilter;
        private readonly ListView lvRules;
        private readonly Button btnEditRule, btnToggleEn, btnToggleAct, btnDeleteRule;

        private HostStatusSnapshot CurrentStatus = new();
        private bool ClosingStarted;

        private bool IsClosingOrDisposed => ClosingStarted || IsDisposed || Disposing;

        public DirectionalRulesForm(MainForm hostCtrl, AppConfig cfg, SshLinuxFwClient ssh, string direction)
        {
            HostCtrl = hostCtrl;
            Config = cfg;
            Ssh = ssh;
            IsIn = string.Equals(direction, "In", StringComparison.OrdinalIgnoreCase);
            Direction = IsIn ? "In" : "Out";
            IsDark = Utils.IsDarkModeActive(cfg);

            this.Text = IsIn
                ? Utils.T("Inbound Rules (Windows Firewall Style) - LinuxFW", "Quy tắc Chiều Vào (Inbound Rules) - LinuxFW")
                : Utils.T("Outbound Rules (Windows Firewall Style) - LinuxFW", "Quy tắc Chiều Ra (Outbound Rules) - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(1120, 640);
            this.MinimumSize = new Size(940, 560);
            this.KeyPreview = true;
            this.FormClosing += (_, _) => ClosingStarted = true;
            this.KeyDown += async (_, e) =>
            {
                if (e.KeyCode == Keys.F5) { e.Handled = true; await ReloadAsync(); }
                else if (e.Control && e.KeyCode == Keys.F) { e.Handled = true; txtSearch.Focus(); txtSearch.SelectAll(); }
                else if (e.KeyCode == Keys.Delete && lvRules.Focused && lvRules.SelectedItems.Count > 0) { e.Handled = true; await DeleteSelectedAsync(); }
            };

            Color bannerBg = IsIn
                ? (IsDark ? Color.FromArgb(135, 65, 15) : Color.FromArgb(255, 234, 204))
                : (IsDark ? Color.FromArgb(22, 68, 120) : Color.FromArgb(216, 236, 255));
            Color bannerFg = IsIn
                ? (IsDark ? Color.FromArgb(255, 236, 210) : Color.FromArgb(130, 50, 0))
                : (IsDark ? Color.FromArgb(225, 242, 255) : Color.FromArgb(14, 64, 125));

            var pnlTop = new Panel { Dock = DockStyle.Top, Height = 40, BackColor = bannerBg };
            lblBanner = new Label
            {
                Text = IsIn
                    ? Utils.T("⬇ INBOUND RULES (Incoming Traffic to Linux Host)", "⬇ QUY TẮC CHIỀU VÀO (INBOUND RULES — Kết nối từ ngoài vào máy chủ)")
                    : Utils.T("⬆ OUTBOUND RULES (Outgoing Traffic from Linux Host / Apps)", "⬆ QUY TẮC CHIỀU RA (OUTBOUND RULES — Ứng dụng trên máy chủ gọi ra ngoài)"),
                Font = new Font(this.Font, FontStyle.Bold),
                ForeColor = bannerFg,
                BackColor = Color.Transparent,
                Location = new Point(12, 10),
                Size = new Size(640, 20),
                AutoEllipsis = true
            };
            lblStatus = new Label
            {
                Text = Utils.T("Loading...", "Đang tải..."),
                ForeColor = bannerFg,
                BackColor = Color.Transparent,
                Location = new Point(660, 10),
                Size = new Size(448, 20),
                TextAlign = ContentAlignment.MiddleRight,
                Anchor = AnchorStyles.Top | AnchorStyles.Right,
                AutoEllipsis = true
            };
            pnlTop.Controls.AddRange(new Control[] { lblBanner, lblStatus });

            var pnlSearch = new Panel { Dock = DockStyle.Top, Height = 36 };
            pnlSearch.Controls.Add(new Label { Text = Utils.T("Filter:", "Tìm:"), Location = new Point(12, 10), AutoSize = true });
            txtSearch = new TextBox { Location = new Point(54, 7), Width = 340 };
            Utils.SetPlaceholder(txtSearch, Utils.T("Filter by rule name, app, IP, port... (Ctrl+F)", "Lọc theo tên, app, IP, cổng... (Ctrl+F)"));
            txtSearch.TextChanged += (_, _) => RenderList();
            var btnClear = new Button { Text = "×", Location = new Point(398, 6), Size = new Size(28, 24) };
            btnClear.Click += (_, _) => { txtSearch.Clear(); txtSearch.Focus(); };

            cmbActionFilter = new ComboBox { Location = new Point(440, 7), Width = 175, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbActionFilter.Items.AddRange(new object[]
            {
                Utils.T("All Actions (Allow & Block)", "Tất cả (Cho phép & Chặn)"),
                Utils.T("Allow Rules Only", "Chỉ quy tắc Cho phép"),
                Utils.T("Block Rules Only", "Chỉ quy tắc Chặn")
            });
            cmbActionFilter.SelectedIndex = 0;
            cmbActionFilter.SelectedIndexChanged += (_, _) => RenderList();

            cmbCondFilter = new ComboBox { Location = new Point(622, 7), Width = 145, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbCondFilter.Items.AddRange(new object[]
            {
                Utils.T("All Conditions", "Mọi điều kiện"),
                "App",
                "IP",
                "Port",
                "Docker"
            });
            cmbCondFilter.SelectedIndex = 0;
            cmbCondFilter.SelectedIndexChanged += (_, _) => RenderList();

            lblCount = new Label { Location = new Point(776, 10), Size = new Size(332, 18), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, TextAlign = ContentAlignment.MiddleRight, AutoEllipsis = true };
            pnlSearch.Controls.AddRange(new Control[] { txtSearch, btnClear, cmbActionFilter, cmbCondFilter, lblCount });

            // Right-hand Windows Firewall style Actions pane
            var pnlActions = new Panel { Dock = DockStyle.Right, Width = 228, Padding = new Padding(8) };
            int ay = 10;
            Button AddActionBtn(string text, Image? img, EventHandler click)
            {
                var b = new Button { Text = text, Location = new Point(10, ay), Size = new Size(206, 32), Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, TextAlign = ContentAlignment.MiddleLeft };
                if (img != null) { b.Image = img; b.TextImageRelation = TextImageRelation.ImageBeforeText; b.ImageAlign = ContentAlignment.MiddleLeft; }
                b.Click += click;
                pnlActions.Controls.Add(b);
                ay += 38;
                return b;
            }
            pnlActions.Controls.Add(new Label { Text = Utils.T("Actions", "Thao tác Quy tắc"), Font = new Font(this.Font, FontStyle.Bold), Location = new Point(10, 6), AutoSize = true });
            ay = 30;
            AddActionBtn(Utils.T("New Rule...", "Thêm Quy tắc..."), AppIcons.AddBitmap, AsyncAct(AddNewRuleAsync));
            btnEditRule = AddActionBtn(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(EditSelectedRuleAsync));
            btnToggleEn = AddActionBtn(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), null, AsyncAct(ToggleSelectedEnabledAsync));
            btnToggleAct = AddActionBtn(Utils.T("Toggle Allow / Block", "Đổi Mở / Chặn"), null, AsyncAct(ToggleSelectedActionAsync));
            btnDeleteRule = AddActionBtn(Utils.T("Delete Rule", "Xóa quy tắc"), AppIcons.RemoveBitmap, AsyncAct(DeleteSelectedAsync));
            ay += 10;
            AddActionBtn(IsIn ? Utils.T("Outbound Rules...", "Mở Outbound Rules...") : Utils.T("Inbound Rules...", "Mở Inbound Rules..."), null, (_, _) => { if (IsIn) HostCtrl.ShowOutboundRules(); else HostCtrl.ShowInboundRules(); });
            AddActionBtn(Utils.T("Overview...", "Tổng hợp..."), null, AsyncAct(async () => { HostCtrl.ShowRulesManager(LinuxFwManagerForm.TabApps, this); await ReloadAsync(); }));
            AddActionBtn(Utils.T("Show Connections...", "Xem kết nối..."), null, (_, _) => HostCtrl.ShowConnections());
            AddActionBtn(Utils.T("Refresh (F5)", "Làm mới (F5)"), AppIcons.RefreshBitmap, AsyncAct(ReloadAsync));

            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(10, 480), Size = new Size(206, 32), Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right };
            btnClose.Click += (_, _) => Close();
            this.CancelButton = btnClose;
            pnlActions.Controls.Add(btnClose);

            lvRules = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            Utils.SetDoubleBuffering(lvRules, true);
            lvRules.Columns.Add(Utils.T("Rule Name", "Tên quy tắc"), 200);
            lvRules.Columns.Add(Utils.T("Condition", "Loại ĐK"), 95);
            lvRules.Columns.Add(Utils.T("Action", "Hành động"), 80);
            lvRules.Columns.Add(Utils.T("App / Service", "Ứng dụng / Dịch vụ"), 185);
            lvRules.Columns.Add(Utils.T("IP / Subnet", "IP / Mạng LAN"), 135);
            lvRules.Columns.Add(Utils.T("Ports", "Cổng"), 85);
            lvRules.Columns.Add(Utils.T("Proto", "Giao thức"), 70);
            lvRules.Columns.Add(Utils.T("State", "Trạng thái"), 75);
            lvRules.Columns.Add(Utils.T("Note", "Ghi chú"), 130);
            ListViewSortHelper.Attach(lvRules, col => col == 5 ? SortColumnKind.Numeric : (col == 4 ? SortColumnKind.IpAddress : SortColumnKind.Text));
            lvRules.DoubleClick += AsyncAct(EditSelectedRuleAsync);
            lvRules.SelectedIndexChanged += (_, _) => UpdateSelectionButtonsState();

            var ctx = new ContextMenuStrip();
            ctx.Items.Add(Utils.T("New Rule (App / IP / Port)...", "Thêm Quy tắc mới..."), AppIcons.AddBitmap, AsyncAct(AddNewRuleAsync));
            ctx.Items.Add(Utils.T("Edit Rule...", "Sửa quy tắc..."), AppIcons.EditBitmap, AsyncAct(EditSelectedRuleAsync));
            ctx.Items.Add(Utils.T("Enable / Disable", "Bật / Tắt quy tắc"), null, AsyncAct(ToggleSelectedEnabledAsync));
            ctx.Items.Add(Utils.T("Toggle Allow / Block", "Đổi Cho phép ↔ Chặn"), null, AsyncAct(ToggleSelectedActionAsync));
            ctx.Items.Add(new ToolStripSeparator());
            ctx.Items.Add(Utils.T("Delete Selected", "Xóa quy tắc chọn"), AppIcons.RemoveBitmap, AsyncAct(DeleteSelectedAsync));
            lvRules.ContextMenuStrip = ctx;

            Controls.AddRange(new Control[] { lvRules, pnlActions, pnlSearch, pnlTop });
            Utils.ApplyTheme(this, cfg, lvRules);
            pnlTop.BackColor = bannerBg;
            foreach (Control c in pnlTop.Controls)
            {
                c.BackColor = bannerBg;
                c.ForeColor = bannerFg;
            }
            UpdateSelectionButtonsState();
            _ = ReloadAsync();
        }

        private void UpdateSelectionButtonsState()
        {
            if (IsClosingOrDisposed) return;
            int count = lvRules.SelectedItems.Count;
            bool editable = count == 1 && lvRules.SelectedItems[0].Tag is DirectionalRuleRow rr && rr.SourceKind != RuleSourceKind.PortBlocklist;
            btnEditRule.Enabled = editable;
            btnToggleEn.Enabled = count > 0;
            btnToggleAct.Enabled = count > 0;
            btnDeleteRule.Enabled = count > 0;
        }

        private EventHandler AsyncAct(Func<Task> act) => async (_, _) =>
        {
            if (IsClosingOrDisposed) return;
            try { await act(); }
            catch (ObjectDisposedException) { }
            catch (Exception ex) { if (!IsClosingOrDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        };

        internal async Task ReloadAsync()
        {
            if (IsClosingOrDisposed || !Ssh.IsConnected) return;
            CurrentStatus = await Ssh.GetStatusAsync();
            if (IsClosingOrDisposed) return;
            RenderHeader();
            RenderList();
        }

        private void RenderHeader()
        {
            var cfg = CurrentStatus.Config;
            bool hasAgent = Ssh.IsAgentInstalled;
            if (!hasAgent)
            {
                lblStatus.Text = $"Native ({CurrentStatus.NativeFirewall})";
                return;
            }
            var zp = ZonePolicyHelper.Resolve(cfg);
            if (IsIn)
            {
                lblStatus.Text = $"Mode: {cfg.Mode} | Net: {ZonePolicyHelper.FormatShortVi(zp.InboundInternet, true)} | LAN: {ZonePolicyHelper.FormatShortVi(zp.InboundLan, true)} | SSH: TCP {cfg.ProtectedSshPort}";
            }
            else
            {
                lblStatus.Text = $"Mode: {cfg.Mode} | Net: {ZonePolicyHelper.FormatShortVi(zp.OutboundInternet, false)} | LAN: {ZonePolicyHelper.FormatShortVi(zp.OutboundLan, false)}";
            }
        }

        private void RenderList()
        {
            if (IsClosingOrDisposed) return;
            var rows = DirectionalRuleHelper.ExtractRulesForDirection(CurrentStatus.Config, Direction);
            string q = txtSearch.Text.Trim();
            int actIdx = cmbActionFilter.SelectedIndex;
            string condKey = cmbCondFilter.SelectedIndex switch
            {
                1 => "App",
                2 => "IP",
                3 => "Port",
                4 => "Docker",
                _ => string.Empty
            };
            Color redBg = Utils.GetBlockedRowBackColor(IsDark);
            Color grayBg = Utils.GetDisabledRowBackColor(IsDark);

            lvRules.BeginUpdate();
            lvRules.Items.Clear();
            foreach (var r in rows)
            {
                if (actIdx == 1 && !string.Equals(r.Action, "Allow", StringComparison.OrdinalIgnoreCase)) continue;
                if (actIdx == 2 && !string.Equals(r.Action, "Block", StringComparison.OrdinalIgnoreCase)) continue;
                if (condKey.Length > 0 && r.ConditionKind.IndexOf(condKey, StringComparison.OrdinalIgnoreCase) < 0) continue;
                if (q.Length > 0
                    && r.DisplayName.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && r.AppTarget.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && r.RemoteAddresses.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && r.Ports.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && r.ConditionKind.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0
                    && r.Note.IndexOf(q, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;

                var li = new ListViewItem(new[]
                {
                    r.DisplayName,
                    r.ConditionKind,
                    r.Action,
                    r.AppTarget,
                    r.RemoteAddresses,
                    r.Ports,
                    r.Protocol,
                    r.Disabled ? Utils.T("Disabled", "Đang tắt") : Utils.T("Enabled", "Đang bật"),
                    r.Note
                }) { Tag = r };

                if (r.Disabled) li.BackColor = grayBg;
                else if (string.Equals(r.Action, "Block", StringComparison.OrdinalIgnoreCase)) li.BackColor = redBg;
                lvRules.Items.Add(li);
            }
            lvRules.EndUpdate();
            lblCount.Text = Utils.T($"Showing {lvRules.Items.Count} / {rows.Count} rule(s)", $"Hiển thị {lvRules.Items.Count} / {rows.Count} quy tắc");
            UpdateSelectionButtonsState();
        }

        private async Task SaveAndReloadAsync()
        {
            await Ssh.PushServerConfigAsync(CurrentStatus.Config);
            HostCtrl.ScheduleRefreshFromChild();
            await ReloadAsync();
        }

        private async Task AddNewRuleAsync()
        {
            using var dlg = new UnifiedRuleEditorForm(Direction, Config, Ssh, CurrentStatus);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            DirectionalRuleHelper.ApplyUnifiedRule(CurrentStatus.Config, dlg.Result);
            await SaveAndReloadAsync();
        }

        private async Task EditSelectedRuleAsync()
        {
            if (lvRules.SelectedItems.Count != 1 || lvRules.SelectedItems[0].Tag is not DirectionalRuleRow r) return;
            var editSpec = DirectionalRuleHelper.BuildEditSpec(CurrentStatus.Config, r);
            if (editSpec != null)
            {
                using var dlg = new UnifiedRuleEditorForm(Direction, Config, Ssh, CurrentStatus, editSpec);
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                DirectionalRuleHelper.UpdateExistingRule(CurrentStatus.Config, r, dlg.Result);
                await SaveAndReloadAsync();
                return;
            }
            if (r.SourceKind == RuleSourceKind.DockerContainer)
            {
                var dr = CurrentStatus.Config.DockerRules.FirstOrDefault(x => x.Id == r.DockerRuleId);
                if (dr == null) return;
                if (EditDockerPolicyDialog(Utils.T($"Docker Policy: {dr.ContainerName} ({dr.Address})", $"Chính sách Docker: {dr.ContainerName} ({dr.Address})"), dr.OutboundPolicy, out string nextPol))
                {
                    dr.OutboundPolicy = nextPol;
                    await SaveAndReloadAsync();
                }
                return;
            }
            if (r.SourceKind == RuleSourceKind.DockerDefault)
            {
                string cur = string.IsNullOrEmpty(CurrentStatus.Config.DockerDefaultOutbound) ? "AllowAll" : CurrentStatus.Config.DockerDefaultOutbound!;
                if (EditDockerPolicyDialog(Utils.T("Docker Default Outbound Policy (All Containers)", "Chính sách Mặc định Chiều Ra Docker"), cur, out string nextPol))
                {
                    CurrentStatus.Config.DockerDefaultOutbound = nextPol;
                    await SaveAndReloadAsync();
                }
            }
        }

        private bool EditDockerPolicyDialog(string title, string currentPolicy, out string selectedPolicy)
        {
            selectedPolicy = currentPolicy;
            using var f = new Form
            {
                Text = title,
                Icon = AppIcons.ShieldBlue,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                ClientSize = new Size(430, 140)
            };
            f.Controls.Add(new Label { Text = Utils.T("Docker Outbound / Isolation Policy:", "Chính sách Container Docker:"), Location = new Point(12, 14), AutoSize = true });
            var cmb = new ComboBox { Location = new Point(12, 38), Width = 406, DropDownStyle = ComboBoxStyle.DropDownList };
            cmb.Items.AddRange(new object[]
            {
                "AllowAll",
                "BlockInternet",
                "BlockAll"
            });
            int idx = cmb.FindStringExact(currentPolicy);
            cmb.SelectedIndex = idx >= 0 ? idx : 1;
            var ok = new Button { Text = Utils.T("Save", "Lưu"), DialogResult = DialogResult.OK, Location = new Point(244, 86), Size = new Size(84, 30) };
            var cancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(334, 86), Size = new Size(84, 30) };
            f.AcceptButton = ok;
            f.CancelButton = cancel;
            f.Controls.AddRange(new Control[] { cmb, ok, cancel });
            Utils.ApplyTheme(f, Config);
            if (f.ShowDialog(this) != DialogResult.OK) return false;
            selectedPolicy = cmb.SelectedItem?.ToString() ?? currentPolicy;
            return true;
        }

        private async Task ToggleSelectedEnabledAsync()
        {
            if (lvRules.SelectedItems.Count == 0) return;
            bool changed = false;
            foreach (ListViewItem li in lvRules.SelectedItems)
                if (li.Tag is DirectionalRuleRow r && DirectionalRuleHelper.ToggleEnabled(CurrentStatus.Config, r))
                    changed = true;
            if (changed) await SaveAndReloadAsync();
        }

        private async Task ToggleSelectedActionAsync()
        {
            if (lvRules.SelectedItems.Count == 0) return;
            bool changed = false;
            foreach (ListViewItem li in lvRules.SelectedItems)
                if (li.Tag is DirectionalRuleRow r && DirectionalRuleHelper.ToggleAllowBlock(CurrentStatus.Config, r))
                    changed = true;
            if (changed) await SaveAndReloadAsync();
        }

        private async Task DeleteSelectedAsync()
        {
            if (lvRules.SelectedItems.Count == 0) return;
            bool changed = false;
            foreach (ListViewItem li in lvRules.SelectedItems)
                if (li.Tag is DirectionalRuleRow r && DirectionalRuleHelper.DeleteRule(CurrentStatus.Config, r))
                    changed = true;
            if (changed) await SaveAndReloadAsync();
        }
    }
}
