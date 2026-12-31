using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class ScheduleEditorDialog : Form
    {
        private readonly CheckBox chkEnabled;
        private readonly ComboBox cmbAction, cmbSubjectKind, cmbDir, cmbProto, cmbOutside;
        private readonly TextBox txtTarget, txtIp, txtPort;
        private readonly RadioButton rbOnce, rbRec;
        private readonly DateTimePicker dtpOnceS, dtpOnceE, dtpRecS, dtpRecE;
        private readonly CheckBox[] chkDays = new CheckBox[7];
        public ScheduleRule Result { get; }

        public ScheduleEditorDialog(ScheduleRule? src, AppConfig cfg)
        {
            Result = src != null ? Utils.DeepClone(src) : new ScheduleRule();
            this.Text = Utils.T("Scheduled Per-App / Firewall Rule", "Lên lịch Chặn / Mở theo App");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false; this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(520, 415);

            int y = 12;
            chkEnabled = new CheckBox { Text = Utils.T("Enabled", "Đang bật"), Location = new Point(14, y), AutoSize = true, Checked = Result.Enabled }; y += 28;

            Controls.Add(new Label { Text = Utils.T("Action / Type:", "Hành động / Loại:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbAction = new ComboBox { Location = new Point(145, y), Width = 110, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAction.Items.AddRange(new object[] { "Block", "Allow" });
            cmbAction.SelectedIndex = string.Equals(Result.Action, "Allow", StringComparison.OrdinalIgnoreCase) ? 1 : 0;

            cmbSubjectKind = new ComboBox { Location = new Point(263, y), Width = 115, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbSubjectKind.Items.AddRange(new object[] { "Executable", "Service", "Global" });
            cmbSubjectKind.SelectedItem = Result.SubjectKind;
            if (cmbSubjectKind.SelectedIndex < 0) cmbSubjectKind.SelectedIndex = 0;

            cmbDir = new ComboBox { Location = new Point(386, y), Width = 118, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDir.Items.AddRange(new object[]
            {
                Utils.T("⬇ In", "⬇ Vào (In)"),
                Utils.T("⬆ Out", "⬆ Ra (Out)"),
                Utils.T("⇅ InOut", "⇅ Cả 2 (InOut)")
            });
            cmbDir.SelectedIndex = string.Equals(Result.Direction, "In", StringComparison.OrdinalIgnoreCase) ? 0
                : (string.Equals(Result.Direction, "InOut", StringComparison.OrdinalIgnoreCase) ? 2 : 1);
            y += 30;

            Controls.Add(new Label { Text = Utils.T("App / Service (*):", "Đường dẫn App (*):"), Location = new Point(14, y + 3), AutoSize = true });
            txtTarget = new TextBox { Location = new Point(145, y), Width = 359, Text = Result.Target }; y += 30;

            Controls.Add(new Label { Text = Utils.T("Remote IP:", "IP Đích:"), Location = new Point(14, y + 3), AutoSize = true });
            txtIp = new TextBox { Location = new Point(145, y), Width = 160, Text = Result.RemoteAddresses ?? "" };
            Controls.Add(new Label { Text = Utils.T("Port:", "Cổng:"), Location = new Point(312, y + 3), AutoSize = true });
            txtPort = new TextBox { Location = new Point(352, y), Width = 72, Text = Result.Ports ?? "" };
            cmbProto = new ComboBox { Location = new Point(430, y), Width = 74, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { "any", "tcp", "udp" });
            cmbProto.SelectedItem = Result.Protocol;
            if (cmbProto.SelectedIndex < 0) cmbProto.SelectedIndex = 0;
            y += 34;

            rbOnce = new RadioButton { Text = Utils.T("One-time range", "Một lần theo ngày giờ"), Location = new Point(14, y), AutoSize = true, Checked = Result.Kind == "OnceRange" };
            rbRec = new RadioButton { Text = Utils.T("Recurring days & hours", "Lặp lại hàng tuần"), Location = new Point(210, y), AutoSize = true, Checked = Result.Kind != "OnceRange" };
            y += 28;

            Controls.Add(new Label { Text = Utils.T("Start -> End:", "Bắt đầu -> Kết thúc:"), Location = new Point(14, y + 3), AutoSize = true });
            dtpOnceS = new DateTimePicker { Format = DateTimePickerFormat.Custom, CustomFormat = "yyyy-MM-dd HH:mm", Location = new Point(145, y), Width = 172, Value = Result.StartTimeUtc?.ToLocalTime() ?? DateTime.Now };
            dtpOnceE = new DateTimePicker { Format = DateTimePickerFormat.Custom, CustomFormat = "yyyy-MM-dd HH:mm", Location = new Point(328, y), Width = 176, Value = Result.EndTimeUtc?.ToLocalTime() ?? DateTime.Now.AddHours(2) };
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Hours (your TZ):", "Khung giờ (giờ máy bạn):"), Location = new Point(14, y + 3), AutoSize = true });
            dtpRecS = new DateTimePicker { Format = DateTimePickerFormat.Time, ShowUpDown = true, Location = new Point(145, y), Width = 110, Value = DateTime.Today.AddSeconds(Result.StartSeconds) };
            dtpRecE = new DateTimePicker { Format = DateTimePickerFormat.Time, ShowUpDown = true, Location = new Point(268, y), Width = 110, Value = DateTime.Today.AddSeconds(Result.EndSeconds) };
            var tz = TimeZoneInfo.Local.GetUtcOffset(DateTime.Now);
            Controls.Add(new Label { Text = $"UTC{(tz >= TimeSpan.Zero ? "+" : "-")}{tz:hh\\:mm}", Location = new Point(386, y + 4), AutoSize = true });
            y += 34;

            string[] dn = Utils.IsVietnameseUi
                ? new[] { "CN", "T2", "T3", "T4", "T5", "T6", "T7" }
                : new[] { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
            for (int d = 0; d < 7; ++d) { chkDays[d] = new CheckBox { Text = dn[d], Location = new Point(14 + d * 70, y), AutoSize = true, Checked = (Result.DaysMask & (1 << d)) != 0 }; Controls.Add(chkDays[d]); }
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Outside window:", "Ngoài khung giờ:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbOutside = new ComboBox { Location = new Point(145, y), Width = 359, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbOutside.Items.AddRange(new object[]
            {
                Utils.T("Revert (Remove temporary rule)", "Revert (Hoàn tác khi hết giờ)"),
                Utils.T("Opposite (Invert Allow <-> Block)", "Opposite (Đảo ngược Mở <-> Chặn)")
            });
            cmbOutside.SelectedIndex = string.Equals(Result.OutsideBehavior, "Opposite", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            y += 42;

            var btnOk = new Button { Text = Utils.T("Save", "Lưu"), Location = new Point(316, y), Size = new Size(90, 30) };
            btnOk.Click += (_, _) => Save();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(414, y), Size = new Size(90, 30) };
            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;
            Controls.AddRange(new Control[] { chkEnabled, cmbAction, cmbSubjectKind, cmbDir, txtTarget, txtIp, txtPort, cmbProto, rbOnce, rbRec, dtpOnceS, dtpOnceE, dtpRecS, dtpRecE, cmbOutside, btnOk, btnCancel });
            Utils.SetPlaceholder(txtTarget, "/usr/bin/curl, ssh, *");
            Utils.SetPlaceholder(txtIp, "1.1.1.1, 10.0.0.0/8");
            Utils.SetPlaceholder(txtPort, "80,443");
            rbOnce.CheckedChanged += (_, _) => ToggleScheduleKind();
            rbRec.CheckedChanged += (_, _) => ToggleScheduleKind();
            ToggleScheduleKind();
            Utils.ApplyTheme(this, cfg);
        }

        private void ToggleScheduleKind()
        {
            bool once = rbOnce.Checked;
            dtpOnceS.Enabled = once;
            dtpOnceE.Enabled = once;
            dtpRecS.Enabled = !once;
            dtpRecE.Enabled = !once;
            foreach (var c in chkDays) c.Enabled = !once;
        }

        private void Save()
        {
            if (rbOnce.Checked && dtpOnceE.Value <= dtpOnceS.Value)
            {
                MessageBox.Show(this, Utils.T("End time must be after start time.", "Thời gian kết thúc phải sau thời gian bắt đầu."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (rbRec.Checked && Array.TrueForAll(chkDays, c => !c.Checked))
            {
                MessageBox.Show(this, Utils.T("Select at least one day of the week.", "Vui lòng chọn ít nhất một ngày trong tuần."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            Result.Enabled = chkEnabled.Checked;
            Result.Action = cmbAction.SelectedItem?.ToString() ?? "Block";
            Result.SubjectKind = cmbSubjectKind.SelectedItem?.ToString() ?? "Executable";
            Result.Direction = cmbDir.SelectedIndex switch { 0 => "In", 2 => "InOut", _ => "Out" };
            Result.Target = string.IsNullOrWhiteSpace(txtTarget.Text) ? "*" : txtTarget.Text.Trim();
            Result.RemoteAddresses = txtIp.Text.Trim();
            Result.Ports = txtPort.Text.Trim();
            Result.Protocol = cmbProto.SelectedItem?.ToString() ?? "any";
            Result.Kind = rbOnce.Checked ? "OnceRange" : "RecurringDays";
            Result.StartTimeUtc = dtpOnceS.Value.ToUniversalTime();
            Result.EndTimeUtc = dtpOnceE.Value.ToUniversalTime();
            Result.StartSeconds = (int)dtpRecS.Value.TimeOfDay.TotalSeconds;
            Result.EndSeconds = (int)dtpRecE.Value.TimeOfDay.TotalSeconds;
            int mask = 0; for (int d = 0; d < 7; ++d) if (chkDays[d].Checked) mask |= (1 << d);
            Result.DaysMask = mask;
            Result.UtcOffsetMinutes = (int)Math.Round(TimeZoneInfo.Local.GetUtcOffset(DateTime.Now).TotalMinutes);
            Result.OutsideBehavior = cmbOutside.SelectedIndex == 1 ? "Opposite" : "Revert";
            DialogResult = DialogResult.OK; Close();
        }
    }

    internal sealed class RemoteSchedulesForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly ListView list;
        private readonly Label lblStatus;
        private readonly Button btnAdd, btnEdit, btnToggle, btnDel, btnRef;
        private List<ScheduleRule> CurrentSchedules = new();

        public RemoteSchedulesForm(AppConfig cfg, SshLinuxFwClient ssh)
        {
            Config = cfg; Ssh = ssh;
            this.Text = Utils.T("LinuxFW Scheduled Per-App Rules", "Lên lịch Chặn / Mở trên LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(900, 448);
            this.MinimumSize = new Size(760, 360);
            this.KeyPreview = true;

            list = new ListView { Location = new Point(12, 12), Size = new Size(876, 355), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            list.Columns.Add(Utils.T("Target (App / Service)", "Đối tượng"), 240);
            list.Columns.Add(Utils.T("Action", "Hành động"), 90);
            list.Columns.Add(Utils.T("Scope / Ports", "Phạm vi / Cổng"), 200);
            list.Columns.Add(Utils.T("Window", "Khung giờ"), 210);
            list.Columns.Add(Utils.T("Status", "Trạng thái"), 120);
            ListViewSortHelper.Attach(list);

            bool dark = Utils.IsDarkModeActive(cfg);
            var leg = Utils.CreateLegendStrip(dark, (Utils.GetBlockedRowBackColor(dark), Utils.T("Red: Block", "Đỏ: Chặn")), (dark ? Color.FromArgb(30, 30, 30) : SystemColors.Window, Utils.T("No color: Allow", "Không màu: Cho phép")), (Utils.GetDisabledRowBackColor(dark), Utils.T("Gray: Disabled", "Xám: Tắt")));
            leg.Location = new Point(12, 376); leg.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            lblStatus = new Label { Location = new Point(360, 376), Size = new Size(528, 20), Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, TextAlign = ContentAlignment.MiddleRight, AutoEllipsis = true };

            int by = 406;
            btnAdd = new Button { Text = Utils.T("Add...", "Thêm..."), Location = new Point(12, by), Size = new Size(92, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnAdd.Click += async (_, _) => await AddAsync();
            btnEdit = new Button { Text = Utils.T("Edit...", "Sửa..."), Location = new Point(110, by), Size = new Size(88, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.EditBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnEdit.Click += async (_, _) => await EditSelectedAsync();
            btnToggle = new Button { Text = Utils.T("On / Off", "Bật / Tắt"), Location = new Point(204, by), Size = new Size(88, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            btnToggle.Click += async (_, _) => await ToggleSelectedAsync();
            btnDel = new Button { Text = Utils.T("Delete", "Xóa"), Location = new Point(298, by), Size = new Size(92, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnDel.Click += async (_, _) => await DeleteAsync();
            btnRef = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(688, by), Size = new Size(94, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnRef.Click += async (_, _) => await ReloadAsync();
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(790, by), Size = new Size(98, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            list.DoubleClick += async (_, _) => await EditSelectedAsync();
            Controls.AddRange(new Control[] { list, leg, lblStatus, btnAdd, btnEdit, btnToggle, btnDel, btnRef, btnClose });
            this.KeyDown += async (_, e) =>
            {
                if (e.KeyCode == Keys.F5) { e.Handled = true; await ReloadAsync(); }
                else if (e.KeyCode == Keys.Delete && list.Focused && list.SelectedItems.Count > 0) { e.Handled = true; await DeleteAsync(); }
            };
            Utils.ApplyTheme(this, cfg, list);
            _ = ReloadAsync();
        }

        private void SetBusy(bool busy)
        {
            if (IsDisposed) return;
            UseWaitCursor = busy;
            btnAdd.Enabled = btnEdit.Enabled = btnToggle.Enabled = btnDel.Enabled = btnRef.Enabled = !busy;
        }

        private async Task ReloadAsync()
        {
            if (!Ssh.IsConnected)
            {
                lblStatus.Text = Utils.T("Disconnected — connect SSH first.", "Chưa kết nối SSH.");
                return;
            }
            SetBusy(true);
            lblStatus.Text = Utils.T("Loading schedules...", "Đang tải lịch trình...");
            try
            {
                var st = await Ssh.GetStatusAsync();
                if (IsDisposed) return;
                CurrentSchedules = st.Config.Schedules;
                Render();
                lblStatus.Text = CurrentSchedules.Count == 0
                    ? Utils.T("No scheduled rules — click 'Add...' to create one.", "Chưa có lịch trình nào — bấm 'Thêm...' để tạo mới.")
                    : Utils.T($"{CurrentSchedules.Count} schedule(s)", $"{CurrentSchedules.Count} lịch trình");
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); }
        }

        private void Render()
        {
            bool dark = Utils.IsDarkModeActive(Config);
            list.BeginUpdate(); list.Items.Clear();
            foreach (var sr in CurrentSchedules)
            {
                string win = sr.Kind == "OnceRange" ? $"{sr.StartTimeUtc?.ToLocalTime():MM-dd HH:mm}->{sr.EndTimeUtc?.ToLocalTime():MM-dd HH:mm}"
                    : $"{TimeSpan.FromSeconds(sr.StartSeconds):hh\\:mm}-{TimeSpan.FromSeconds(sr.EndSeconds):hh\\:mm}";
                string dirBadge = sr.Direction switch { "In" => "⬇ IN", "Out" => "⬆ OUT", _ => "⇅ IN+OUT" };
                var li = new ListViewItem(new[] { $"{sr.SubjectKind}: {sr.Target}", sr.Action, $"{dirBadge} {sr.RemoteAddresses} {sr.Ports}/{sr.Protocol}".Trim(), win, sr.Enabled ? Utils.T("Enabled", "Đang bật") : Utils.T("Disabled", "Đang tắt") }) { Tag = sr };
                if (!sr.Enabled) li.BackColor = Utils.GetDisabledRowBackColor(dark);
                else if (string.Equals(sr.Action, "Block", StringComparison.OrdinalIgnoreCase)) li.BackColor = Utils.GetBlockedRowBackColor(dark);
                list.Items.Add(li);
            }
            list.EndUpdate();
        }

        private async Task AddAsync()
        {
            if (!Ssh.IsConnected) return;
            using var dlg = new ScheduleEditorDialog(null, Config);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            SetBusy(true);
            try
            {
                var st = await Ssh.GetStatusAsync();
                st.Config.Schedules.Add(dlg.Result);
                await Ssh.PushServerConfigAsync(st.Config);
                await ReloadAsync();
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); }
        }

        private async Task EditSelectedAsync()
        {
            if (!Ssh.IsConnected || list.SelectedItems.Count != 1 || list.SelectedItems[0].Tag is not ScheduleRule sr) return;
            using var dlg = new ScheduleEditorDialog(sr, Config);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            SetBusy(true);
            try
            {
                var st = await Ssh.GetStatusAsync();
                int idx = st.Config.Schedules.FindIndex(x => x.Id == sr.Id);
                if (idx >= 0) st.Config.Schedules[idx] = dlg.Result;
                await Ssh.PushServerConfigAsync(st.Config);
                await ReloadAsync();
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); }
        }

        private async Task ToggleSelectedAsync()
        {
            if (!Ssh.IsConnected || list.SelectedItems.Count == 0) return;
            var ids = new HashSet<string>();
            foreach (ListViewItem li in list.SelectedItems) if (li.Tag is ScheduleRule sr) ids.Add(sr.Id);
            SetBusy(true);
            try
            {
                var st = await Ssh.GetStatusAsync();
                foreach (var s in st.Config.Schedules) if (ids.Contains(s.Id)) s.Enabled = !s.Enabled;
                await Ssh.PushServerConfigAsync(st.Config);
                await ReloadAsync();
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); }
        }

        private async Task DeleteAsync()
        {
            if (!Ssh.IsConnected || list.SelectedItems.Count == 0) return;
            if (MessageBox.Show(this, Utils.T($"Delete {list.SelectedItems.Count} selected schedule rule(s)?", $"Xóa {list.SelectedItems.Count} lịch trình đã chọn?"), "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            var ids = new HashSet<string>();
            foreach (ListViewItem li in list.SelectedItems) if (li.Tag is ScheduleRule sr) ids.Add(sr.Id);
            SetBusy(true);
            try
            {
                var st = await Ssh.GetStatusAsync();
                st.Config.Schedules.RemoveAll(x => ids.Contains(x.Id));
                await Ssh.PushServerConfigAsync(st.Config);
                await ReloadAsync();
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { SetBusy(false); }
        }
    }
}
