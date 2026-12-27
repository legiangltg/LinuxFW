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
            cmbDir.Items.AddRange(new object[] { "In", "Out", "InOut" });
            cmbDir.SelectedItem = Result.Direction;
            if (cmbDir.SelectedIndex < 0) cmbDir.SelectedIndex = 1;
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

            Controls.Add(new Label { Text = "Start -> End:", Location = new Point(14, y + 3), AutoSize = true });
            dtpOnceS = new DateTimePicker { Format = DateTimePickerFormat.Custom, CustomFormat = "yyyy-MM-dd HH:mm", Location = new Point(145, y), Width = 172, Value = Result.StartTimeUtc?.ToLocalTime() ?? DateTime.Now };
            dtpOnceE = new DateTimePicker { Format = DateTimePickerFormat.Custom, CustomFormat = "yyyy-MM-dd HH:mm", Location = new Point(328, y), Width = 176, Value = Result.EndTimeUtc?.ToLocalTime() ?? DateTime.Now.AddHours(2) };
            y += 32;

            Controls.Add(new Label { Text = "Hours:", Location = new Point(14, y + 3), AutoSize = true });
            dtpRecS = new DateTimePicker { Format = DateTimePickerFormat.Time, ShowUpDown = true, Location = new Point(145, y), Width = 110, Value = DateTime.Today.AddSeconds(Result.StartSeconds) };
            dtpRecE = new DateTimePicker { Format = DateTimePickerFormat.Time, ShowUpDown = true, Location = new Point(268, y), Width = 110, Value = DateTime.Today.AddSeconds(Result.EndSeconds) };
            y += 34;

            string[] dn = { "CN", "T2", "T3", "T4", "T5", "T6", "T7" };
            for (int d = 0; d < 7; ++d) { chkDays[d] = new CheckBox { Text = dn[d], Location = new Point(14 + d * 70, y), AutoSize = true, Checked = (Result.DaysMask & (1 << d)) != 0 }; Controls.Add(chkDays[d]); }
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Outside window:", "Ngoài khung giờ:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbOutside = new ComboBox { Location = new Point(145, y), Width = 359, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbOutside.Items.AddRange(new object[] { "Revert", "Opposite" });
            cmbOutside.SelectedIndex = string.Equals(Result.OutsideBehavior, "Opposite", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            y += 42;

            var btnOk = new Button { Text = Utils.T("Save", "Lưu"), Location = new Point(316, y), Size = new Size(90, 30) };
            btnOk.Click += (_, _) => Save();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(414, y), Size = new Size(90, 30) };
            this.CancelButton = btnCancel;
            Controls.AddRange(new Control[] { chkEnabled, cmbAction, cmbSubjectKind, cmbDir, txtTarget, txtIp, txtPort, cmbProto, rbOnce, rbRec, dtpOnceS, dtpOnceE, dtpRecS, dtpRecE, cmbOutside, btnOk, btnCancel });
            Utils.ApplyTheme(this, cfg);
        }

        private void Save()
        {
            Result.Enabled = chkEnabled.Checked;
            Result.Action = cmbAction.SelectedItem?.ToString() ?? "Block";
            Result.SubjectKind = cmbSubjectKind.SelectedItem?.ToString() ?? "Executable";
            Result.Direction = cmbDir.SelectedItem?.ToString() ?? "Out";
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
            Result.OutsideBehavior = cmbOutside.SelectedItem?.ToString() ?? "Revert";
            DialogResult = DialogResult.OK; Close();
        }
    }

    internal sealed class RemoteSchedulesForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient Ssh;
        private readonly ListView list;
        private List<ScheduleRule> CurrentSchedules = new();

        public RemoteSchedulesForm(AppConfig cfg, SshLinuxFwClient ssh)
        {
            Config = cfg; Ssh = ssh;
            this.Text = Utils.T("LinuxFW Scheduled Per-App Rules", "Lên lịch Chặn / Mở trên LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(900, 448);

            list = new ListView { Location = new Point(12, 12), Size = new Size(876, 355), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = true };
            list.Columns.Add(Utils.T("Target (App / Service)", "Đối tượng"), 240);
            list.Columns.Add(Utils.T("Action", "Hành động"), 90);
            list.Columns.Add(Utils.T("Scope / Ports", "Phạm vi / Cổng"), 200);
            list.Columns.Add(Utils.T("Window", "Khung giờ"), 210);
            list.Columns.Add(Utils.T("Status", "Trạng thái"), 120);
            ListViewSortHelper.Attach(list);

            bool dark = Utils.IsDarkModeActive(cfg);
            var leg = Utils.CreateLegendStrip(dark, (Utils.GetBlockedRowBackColor(dark), "Red: Block"), (dark ? Color.FromArgb(30, 30, 30) : SystemColors.Window, "No color: Allow"), (Utils.GetDisabledRowBackColor(dark), "Gray: Disabled"));
            leg.Location = new Point(12, 376); leg.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;

            int by = 406;
            var btnAdd = new Button { Text = Utils.T("Add...", "Thêm..."), Location = new Point(12, by), Size = new Size(92, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnAdd.Click += async (_, _) => await AddAsync();
            var btnEdit = new Button { Text = Utils.T("Edit...", "Sửa..."), Location = new Point(110, by), Size = new Size(88, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.EditBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnEdit.Click += async (_, _) => await EditSelectedAsync();
            var btnToggle = new Button { Text = Utils.T("On / Off", "Bật / Tắt"), Location = new Point(204, by), Size = new Size(88, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            btnToggle.Click += async (_, _) => await ToggleSelectedAsync();
            var btnDel = new Button { Text = Utils.T("Delete", "Xóa"), Location = new Point(298, by), Size = new Size(92, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Left, Image = AppIcons.RemoveBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnDel.Click += async (_, _) => await DeleteAsync();
            var btnRef = new Button { Text = Utils.T("Refresh", "Làm mới"), Location = new Point(688, by), Size = new Size(94, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            btnRef.Click += async (_, _) => await ReloadAsync();
            var btnClose = new Button { Text = Utils.T("Close", "Đóng"), DialogResult = DialogResult.OK, Location = new Point(790, by), Size = new Size(98, 30), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
            this.CancelButton = btnClose;

            list.DoubleClick += async (_, _) => await EditSelectedAsync();
            Controls.AddRange(new Control[] { list, leg, btnAdd, btnEdit, btnToggle, btnDel, btnRef, btnClose });
            Utils.ApplyTheme(this, cfg, list);
            _ = ReloadAsync();
        }

        private async Task ReloadAsync()
        {
            if (!Ssh.IsConnected) return;
            var st = await Ssh.GetStatusAsync();
            CurrentSchedules = st.Config.Schedules;
            Render();
        }

        private void Render()
        {
            bool dark = Utils.IsDarkModeActive(Config);
            list.BeginUpdate(); list.Items.Clear();
            foreach (var sr in CurrentSchedules)
            {
                string win = sr.Kind == "OnceRange" ? $"{sr.StartTimeUtc?.ToLocalTime():MM-dd HH:mm}->{sr.EndTimeUtc?.ToLocalTime():MM-dd HH:mm}"
                    : $"{TimeSpan.FromSeconds(sr.StartSeconds):hh\\:mm}-{TimeSpan.FromSeconds(sr.EndSeconds):hh\\:mm}";
                var li = new ListViewItem(new[] { $"{sr.SubjectKind}: {sr.Target}", sr.Action, $"{sr.Direction} {sr.RemoteAddresses} {sr.Ports}/{sr.Protocol}".Trim(), win, sr.Enabled ? "Enabled" : "Disabled" }) { Tag = sr };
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
            var st = await Ssh.GetStatusAsync();
            st.Config.Schedules.Add(dlg.Result);
            await Ssh.PushServerConfigAsync(st.Config);
            await ReloadAsync();
        }

        private async Task EditSelectedAsync()
        {
            if (!Ssh.IsConnected || list.SelectedItems.Count != 1 || list.SelectedItems[0].Tag is not ScheduleRule sr) return;
            using var dlg = new ScheduleEditorDialog(sr, Config);
            if (dlg.ShowDialog(this) != DialogResult.OK) return;
            var st = await Ssh.GetStatusAsync();
            int idx = st.Config.Schedules.FindIndex(x => x.Id == sr.Id);
            if (idx >= 0) st.Config.Schedules[idx] = dlg.Result;
            await Ssh.PushServerConfigAsync(st.Config);
            await ReloadAsync();
        }

        private async Task ToggleSelectedAsync()
        {
            if (!Ssh.IsConnected || list.SelectedItems.Count == 0) return;
            var ids = new HashSet<string>();
            foreach (ListViewItem li in list.SelectedItems) if (li.Tag is ScheduleRule sr) ids.Add(sr.Id);
            var st = await Ssh.GetStatusAsync();
            foreach (var s in st.Config.Schedules) if (ids.Contains(s.Id)) s.Enabled = !s.Enabled;
            await Ssh.PushServerConfigAsync(st.Config);
            await ReloadAsync();
        }

        private async Task DeleteAsync()
        {
            if (!Ssh.IsConnected || list.SelectedItems.Count == 0) return;
            var ids = new HashSet<string>();
            foreach (ListViewItem li in list.SelectedItems) if (li.Tag is ScheduleRule sr) ids.Add(sr.Id);
            var st = await Ssh.GetStatusAsync();
            st.Config.Schedules.RemoveAll(x => ids.Contains(x.Id));
            await Ssh.PushServerConfigAsync(st.Config);
            await ReloadAsync();
        }
    }
}
