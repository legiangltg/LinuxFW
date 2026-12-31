using System;
using System.Drawing;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class SettingsForm : Form
    {
        private sealed class IdLabel
        {
            public string Id { get; }
            private readonly string Label;
            public IdLabel(string id, string label) { Id = id; Label = label; }
            public override string ToString() => Label;
        }

        private readonly AppConfig Config;
        private readonly ComboBox cmbLang, cmbTheme, cmbExit;
        private readonly CheckBox chkNotifyOut, chkNotifyIn, chkSuppressFullscreen, chkAutoBackup, chkAutoConnect, chkChangePass;
        private readonly TextBox txtPass1, txtPass2;

        public bool BackupRestored { get; private set; }
        public bool AppearanceChanged { get; private set; }

        public SettingsForm(AppConfig cfg)
        {
            Config = cfg;
            this.Text = Utils.T("Settings & Portable Backup - LinuxFW", "Cài đặt & Sao lưu Portable - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(460, 514);

            int y = 16;
            Controls.Add(new Label { Text = Utils.T("Language:", "Ngôn ngữ:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbLang = new ComboBox { Location = new Point(160, y), Width = 280, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbLang.Items.AddRange(new object[] { new IdLabel("auto", Utils.T("Auto (Windows OS)", "Tự động (Theo Windows)")), new IdLabel("vi", "Tiếng Việt (Vietnamese)"), new IdLabel("en", "English") });
            SelectById(cmbLang, cfg.Language);
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Theme:", "Giao diện (Theme):"), Location = new Point(14, y + 3), AutoSize = true });
            cmbTheme = new ComboBox { Location = new Point(160, y), Width = 280, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbTheme.Items.AddRange(new object[] { new IdLabel("auto", Utils.T("Auto (Windows Theme)", "Tự động (Theo Windows)")), new IdLabel("dark", Utils.T("Dark Mode", "Nền tối (Dark Mode)")), new IdLabel("light", Utils.T("Light Mode", "Nền sáng (Light Mode)")) });
            SelectById(cmbTheme, cfg.UiTheme);
            y += 32;

            Controls.Add(new Label { Text = Utils.T("On App Exit:", "Khi thoát app:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbExit = new ComboBox { Location = new Point(160, y), Width = 280, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbExit.Items.AddRange(new object[]
            {
                Utils.T("Restore initial LinuxFW config on exit", "Khôi phục cấu hình ban đầu khi thoát"),
                Utils.T("Ask before exit if changed", "Hỏi trước khi thoát nếu có thay đổi"),
                Utils.T("Keep all rules persistent on Linux", "Giữ quy tắc chạy liên tục trên Linux")
            });
            cmbExit.SelectedIndex = cfg.ExitBehavior == ExitRestoreBehavior.RestoreOriginalOnExit ? 0 : (cfg.ExitBehavior == ExitRestoreBehavior.AskOnExit ? 1 : 2);
            y += 34;

            var grpNotify = new GroupBox { Text = Utils.T("Popup Alerts (Independent Inbound / Outbound)", "Thông báo Popup (Tách riêng Chiều Vào / Chiều Ra)"), Location = new Point(14, y), Size = new Size(428, 102) };
            chkNotifyIn = new CheckBox { Text = Utils.T("⬇ Inbound Alerts: notify external connections IN", "⬇ Chiều Vào (Inbound): báo kết nối từ ngoài VÀO máy chủ"), Location = new Point(12, 22), AutoSize = true, Checked = cfg.NotifyOnBlockedInbound };
            chkNotifyOut = new CheckBox { Text = Utils.T("⬆ Outbound Alerts: notify app connections OUT", "⬆ Chiều Ra (Outbound): báo App trên máy chủ gọi RA ngoài"), Location = new Point(12, 48), AutoSize = true, Checked = cfg.NotifyOnBlockedOutbound };
            chkSuppressFullscreen = new CheckBox { Text = Utils.T("Suppress popups when fullscreen / gaming", "Hoãn popup khi đang Toàn màn hình / Gaming"), Location = new Point(12, 74), AutoSize = true, Checked = cfg.SuppressPopupsInFullscreen };
            grpNotify.Controls.AddRange(new Control[] { chkNotifyIn, chkNotifyOut, chkSuppressFullscreen });
            y += 110;

            chkAutoBackup = new CheckBox { Text = Utils.T("Auto-backup Portable Data before changes", "Tự sao lưu Data trước thay đổi lớn"), Location = new Point(14, y), AutoSize = true, Checked = cfg.AutoBackupOnChange }; y += 26;
            chkAutoConnect = new CheckBox { Text = Utils.T("Auto-connect to active server on startup", "Tự động kết nối máy chủ gần nhất khi mở app"), Location = new Point(14, y), AutoSize = true, Checked = cfg.AutoConnectLastHostOnStartup }; y += 32;

            var grpPass = new GroupBox { Text = Utils.T("App Password Protection", "Khóa bảo vệ bằng Mật khẩu"), Location = new Point(14, y), Size = new Size(428, 108) };
            chkChangePass = new CheckBox { Text = Utils.T("Set / Change Password (empty = remove lock)", "Đặt / Đổi mật khẩu (để trống = xóa khóa)"), Location = new Point(12, 20), AutoSize = true };
            txtPass1 = new TextBox { Location = new Point(140, 46), Width = 212, UseSystemPasswordChar = true, Enabled = false };
            txtPass2 = new TextBox { Location = new Point(140, 74), Width = 212, UseSystemPasswordChar = true, Enabled = false };
            var chkShowPw = new CheckBox { Text = Utils.T("Show", "Hiện"), Location = new Point(358, 48), AutoSize = true, Enabled = false };
            chkShowPw.CheckedChanged += (_, _) => { txtPass1.UseSystemPasswordChar = txtPass2.UseSystemPasswordChar = !chkShowPw.Checked; };
            grpPass.Controls.Add(new Label { Text = Utils.T("Password:", "Mật khẩu:"), Location = new Point(12, 49), AutoSize = true });
            grpPass.Controls.Add(new Label { Text = Utils.T("Confirm:", "Nhập lại:"), Location = new Point(12, 77), AutoSize = true });
            grpPass.Controls.AddRange(new Control[] { chkChangePass, txtPass1, txtPass2, chkShowPw });
            chkChangePass.CheckedChanged += (_, _) => { txtPass1.Enabled = txtPass2.Enabled = chkShowPw.Enabled = chkChangePass.Checked; };
            y += 118;

            var btnBackup = new Button { Text = Utils.T("Backup (.zip)...", "Sao lưu (.zip)..."), Location = new Point(14, y), Size = new Size(125, 30) };
            btnBackup.Click += (_, _) => { using var sfd = new SaveFileDialog { Filter = "ZIP (*.zip)|*.zip", FileName = $"linuxfw-backup-{DateTime.Now:yyyyMMdd}.zip" }; if (sfd.ShowDialog(this) == DialogResult.OK) { PortableBackupHelper.CreateBackupZip(sfd.FileName); MessageBox.Show(this, Utils.T("Backup saved.", "Đã sao lưu thành công."), "LinuxFW Controller"); } };
            var btnRestore = new Button { Text = Utils.T("Restore (.zip)...", "Khôi phục (.zip)..."), Location = new Point(146, y), Size = new Size(125, 30) };
            btnRestore.Click += (_, _) => { using var ofd = new OpenFileDialog { Filter = "ZIP (*.zip)|*.zip", CheckFileExists = true }; if (ofd.ShowDialog(this) == DialogResult.OK) { PortableBackupHelper.RestoreBackupZip(ofd.FileName); BackupRestored = true; DialogResult = DialogResult.OK; Close(); } };
            y += 42;

            var btnOk = new Button { Text = Utils.T("Save", "Lưu"), Location = new Point(254, y), Size = new Size(90, 30) };
            btnOk.Click += (_, _) => Save();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(352, y), Size = new Size(90, 30) };
            this.CancelButton = btnCancel;
            Controls.AddRange(new Control[] { cmbLang, cmbTheme, cmbExit, grpNotify, chkAutoBackup, chkAutoConnect, grpPass, btnBackup, btnRestore, btnOk, btnCancel });
            Utils.ApplyTheme(this, cfg);
        }

        private static void SelectById(ComboBox cmb, string id)
        {
            for (int i = 0; i < cmb.Items.Count; ++i) if (cmb.Items[i] is IdLabel it && string.Equals(it.Id, id, StringComparison.OrdinalIgnoreCase)) { cmb.SelectedIndex = i; return; }
            if (cmb.Items.Count > 0) cmb.SelectedIndex = 0;
        }

        private void Save()
        {
            if (chkChangePass.Checked)
            {
                if (txtPass1.Text != txtPass2.Text) { MessageBox.Show(this, Utils.T("Passwords do not match.", "Mật khẩu nhập lại không khớp."), "LinuxFW Controller"); return; }
                PasswordLock.SetPassword(txtPass1.Text);
            }
            string newLang = (cmbLang.SelectedItem as IdLabel)?.Id ?? "auto";
            string newTheme = (cmbTheme.SelectedItem as IdLabel)?.Id ?? "auto";
            AppearanceChanged = !string.Equals(Config.Language, newLang, StringComparison.OrdinalIgnoreCase) || !string.Equals(Config.UiTheme, newTheme, StringComparison.OrdinalIgnoreCase);
            Config.Language = newLang; Config.UiTheme = newTheme;
            Config.ExitBehavior = cmbExit.SelectedIndex == 0 ? ExitRestoreBehavior.RestoreOriginalOnExit : (cmbExit.SelectedIndex == 1 ? ExitRestoreBehavior.AskOnExit : ExitRestoreBehavior.KeepChanges);
            Config.NotifyOnBlockedOutbound = chkNotifyOut.Checked; Config.NotifyOnBlockedInbound = chkNotifyIn.Checked;
            Config.SuppressPopupsInFullscreen = chkSuppressFullscreen.Checked; Config.AutoBackupOnChange = chkAutoBackup.Checked;
            Config.AutoConnectLastHostOnStartup = chkAutoConnect.Checked;
            AppConfigStore.Save(Config);
            DialogResult = DialogResult.OK; Close();
        }
    }
}
