using System;
using System.Drawing;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class SshProfileForm : Form
    {
        private readonly TextBox txtName, txtHost, txtUser, txtPass, txtKeyPath, txtPassphrase, txtSudoPw;
        private readonly NumericUpDown numPort, numProtectedPort;
        private readonly RadioButton rbPassword, rbKey;
        private readonly CheckBox chkUseSudo, chkSudoSame;

        private readonly CheckBox chkUseJump;
        private readonly TextBox txtJumpHost, txtJumpUser, txtJumpPass, txtJumpKeyPath, txtJumpPassphrase;
        private readonly NumericUpDown numJumpPort;
        private readonly RadioButton rbJumpPass, rbJumpKey;
        private readonly Button btnJumpBrowse;

        public SshHostProfile ResultProfile { get; private set; }

        public SshProfileForm(SshHostProfile profile, AppConfig cfg)
        {
            ResultProfile = Utils.DeepClone(profile);
            this.Text = Utils.T("Linux SSH Host Profile - LinuxFW", "Cấu hình Máy chủ Linux (SSH) - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(470, 628);

            int y = 14;
            Controls.Add(new Label { Text = Utils.T("Profile Name:", "Tên gợi nhớ:"), Location = new Point(14, y + 3), AutoSize = true });
            txtName = new TextBox { Location = new Point(145, y), Width = 305, Text = profile.Name };
            y += 30;
            Controls.Add(new Label { Text = Utils.T("Host / IP:", "IP / Tên miền:"), Location = new Point(14, y + 3), AutoSize = true });
            txtHost = new TextBox { Location = new Point(145, y), Width = 205, Text = profile.Host };
            Controls.Add(new Label { Text = Utils.T("SSH Port:", "Cổng:"), Location = new Point(356, y + 3), AutoSize = true });
            numPort = new NumericUpDown { Location = new Point(400, y), Width = 50, Minimum = 1, Maximum = 65535, Value = Math.Max(1, profile.Port) };
            y += 30;
            Controls.Add(new Label { Text = Utils.T("Username:", "Tài khoản:"), Location = new Point(14, y + 3), AutoSize = true });
            txtUser = new TextBox { Location = new Point(145, y), Width = 160, Text = profile.Username };
            Controls.Add(new Label { Text = Utils.T("Safe SSH Port:", "Giữ SSH:"), Location = new Point(312, y + 3), AutoSize = true });
            numProtectedPort = new NumericUpDown { Location = new Point(400, y), Width = 50, Minimum = 1, Maximum = 65535, Value = Math.Max(1, profile.ProtectedSshPort) };
            y += 34;

            var grpAuth = new GroupBox { Text = Utils.T("SSH Authentication", "Xác thực SSH"), Location = new Point(14, y), Size = new Size(436, 122) };
            rbPassword = new RadioButton { Text = Utils.T("Password:", "Mật khẩu:"), Location = new Point(12, 22), AutoSize = true, Checked = profile.AuthKind == SshAuthKind.Password };
            txtPass = new TextBox { Location = new Point(130, 20), Width = 232, UseSystemPasswordChar = true, Text = Utils.UnprotectSecret(profile.EncryptedPassword) };
            var chkShowPass = new CheckBox { Text = Utils.T("Show", "Hiện"), Location = new Point(368, 22), AutoSize = true };
            chkShowPass.CheckedChanged += (_, _) => txtPass.UseSystemPasswordChar = !chkShowPass.Checked;
            rbKey = new RadioButton { Text = Utils.T("Private Key:", "Private Key:"), Location = new Point(12, 54), AutoSize = true, Checked = profile.AuthKind == SshAuthKind.PrivateKey };
            txtKeyPath = new TextBox { Location = new Point(130, 52), Width = 212, Text = profile.PrivateKeyPath };
            var btnBrowseKey = new Button { Text = "...", Location = new Point(348, 51), Size = new Size(72, 24) };
            btnBrowseKey.Click += (_, _) => { using var ofd = new OpenFileDialog(); if (ofd.ShowDialog(this) == DialogResult.OK) txtKeyPath.Text = ofd.FileName; };
            grpAuth.Controls.Add(new Label { Text = Utils.T("Key Passphrase:", "Mật khẩu Key:"), Location = new Point(28, 86), AutoSize = true });
            txtPassphrase = new TextBox { Location = new Point(130, 83), Width = 232, UseSystemPasswordChar = true, Text = Utils.UnprotectSecret(profile.EncryptedPassphrase) };
            var chkShowPhrase = new CheckBox { Text = Utils.T("Show", "Hiện"), Location = new Point(368, 85), AutoSize = true };
            chkShowPhrase.CheckedChanged += (_, _) => txtPassphrase.UseSystemPasswordChar = !chkShowPhrase.Checked;
            grpAuth.Controls.AddRange(new Control[] { rbPassword, txtPass, chkShowPass, rbKey, txtKeyPath, btnBrowseKey, txtPassphrase, chkShowPhrase });
            y += 130;

            var grpSudo = new GroupBox { Text = Utils.T("Root / Sudo Escalation", "Quyền quản trị (root / sudo)"), Location = new Point(14, y), Size = new Size(436, 86) };
            chkUseSudo = new CheckBox { Text = Utils.T("Use sudo for non-root user", "Dùng sudo nếu không phải root"), Location = new Point(12, 20), AutoSize = true, Checked = profile.UseSudo };
            chkSudoSame = new CheckBox { Text = Utils.T("Same as SSH password", "Dùng chung mật khẩu SSH"), Location = new Point(220, 20), AutoSize = true, Checked = profile.SudoSameAsSshPassword };
            grpSudo.Controls.Add(new Label { Text = Utils.T("Sudo Password:", "Mật khẩu sudo:"), Location = new Point(12, 50), AutoSize = true });
            txtSudoPw = new TextBox { Location = new Point(130, 47), Width = 232, UseSystemPasswordChar = true, Text = Utils.UnprotectSecret(profile.EncryptedSudoPassword) };
            var chkShowSudo = new CheckBox { Text = Utils.T("Show", "Hiện"), Location = new Point(368, 49), AutoSize = true };
            chkShowSudo.CheckedChanged += (_, _) => txtSudoPw.UseSystemPasswordChar = !chkShowSudo.Checked;
            grpSudo.Controls.AddRange(new Control[] { chkUseSudo, chkSudoSame, txtSudoPw, chkShowSudo });
            y += 94;

            var grpJump = new GroupBox { Text = Utils.T("SSH Jump Host / Bastion (Optional)", "SSH Jump Host / Bastion (Đi qua máy trung gian)"), Location = new Point(14, y), Size = new Size(436, 204) };
            chkUseJump = new CheckBox { Text = Utils.T("Connect via SSH Jump Host (Bastion)", "Kết nối qua SSH Jump Host (Bastion)"), Location = new Point(12, 22), AutoSize = true, Checked = profile.UseJumpHost };
            grpJump.Controls.Add(new Label { Text = Utils.T("Jump Host:", "IP Jump Host:"), Location = new Point(12, 52), AutoSize = true });
            txtJumpHost = new TextBox { Location = new Point(130, 49), Width = 200, Text = profile.JumpHost };
            grpJump.Controls.Add(new Label { Text = Utils.T("Port:", "Cổng:"), Location = new Point(338, 52), AutoSize = true });
            numJumpPort = new NumericUpDown { Location = new Point(374, 49), Width = 48, Minimum = 1, Maximum = 65535, Value = Math.Max(1, profile.JumpPort) };
            grpJump.Controls.Add(new Label { Text = Utils.T("Jump User:", "User Bastion:"), Location = new Point(12, 82), AutoSize = true });
            txtJumpUser = new TextBox { Location = new Point(130, 79), Width = 290, Text = string.IsNullOrWhiteSpace(profile.JumpUsername) ? "root" : profile.JumpUsername };
            rbJumpPass = new RadioButton { Text = Utils.T("Jump Pass:", "Mật khẩu Jump:"), Location = new Point(12, 110), AutoSize = true, Checked = profile.JumpAuthKind == SshAuthKind.Password };
            txtJumpPass = new TextBox { Location = new Point(130, 108), Width = 232, UseSystemPasswordChar = true, Text = Utils.UnprotectSecret(profile.JumpEncryptedPassword) };
            var chkShowJumpPw = new CheckBox { Text = Utils.T("Show", "Hiện"), Location = new Point(368, 110), AutoSize = true };
            chkShowJumpPw.CheckedChanged += (_, _) => txtJumpPass.UseSystemPasswordChar = !chkShowJumpPw.Checked;
            rbJumpKey = new RadioButton { Text = Utils.T("Jump Key:", "Private Key:"), Location = new Point(12, 140), AutoSize = true, Checked = profile.JumpAuthKind == SshAuthKind.PrivateKey };
            txtJumpKeyPath = new TextBox { Location = new Point(130, 138), Width = 212, Text = profile.JumpPrivateKeyPath };
            btnJumpBrowse = new Button { Text = "...", Location = new Point(348, 137), Size = new Size(72, 24) };
            btnJumpBrowse.Click += (_, _) => { using var ofd = new OpenFileDialog(); if (ofd.ShowDialog(this) == DialogResult.OK) txtJumpKeyPath.Text = ofd.FileName; };
            grpJump.Controls.Add(new Label { Text = Utils.T("Passphrase:", "Mật khẩu Key:"), Location = new Point(28, 170), AutoSize = true });
            txtJumpPassphrase = new TextBox { Location = new Point(130, 167), Width = 232, UseSystemPasswordChar = true, Text = Utils.UnprotectSecret(profile.JumpEncryptedPassphrase) };
            var chkShowJumpPhrase = new CheckBox { Text = Utils.T("Show", "Hiện"), Location = new Point(368, 169), AutoSize = true };
            chkShowJumpPhrase.CheckedChanged += (_, _) => txtJumpPassphrase.UseSystemPasswordChar = !chkShowJumpPhrase.Checked;
            grpJump.Controls.AddRange(new Control[] { chkUseJump, txtJumpHost, numJumpPort, txtJumpUser, rbJumpPass, txtJumpPass, chkShowJumpPw, rbJumpKey, txtJumpKeyPath, btnJumpBrowse, txtJumpPassphrase, chkShowJumpPhrase });
            y += 214;

            var btnTest = new Button { Text = Utils.T("Test SSH", "Kiểm tra SSH"), Location = new Point(14, y), Size = new Size(125, 30) };
            btnTest.Click += async (_, _) => await TestConnectionAsync(btnTest);
            var btnOk = new Button { Text = Utils.T("Save", "Lưu"), Location = new Point(260, y), Size = new Size(90, 30) };
            btnOk.Click += (_, _) => Save();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(360, y), Size = new Size(90, 30) };
            this.AcceptButton = btnOk; this.CancelButton = btnCancel;
            Controls.AddRange(new Control[] { txtName, txtHost, numPort, txtUser, numProtectedPort, grpAuth, grpSudo, grpJump, btnTest, btnOk, btnCancel });

            void SyncUi()
            {
                txtPass.Enabled = chkShowPass.Enabled = rbPassword.Checked;
                txtKeyPath.Enabled = txtPassphrase.Enabled = chkShowPhrase.Enabled = rbKey.Checked;
                bool sudoNeeded = chkUseSudo.Checked && !string.Equals(txtUser.Text.Trim(), "root", StringComparison.Ordinal);
                chkSudoSame.Enabled = sudoNeeded;
                txtSudoPw.Enabled = chkShowSudo.Enabled = sudoNeeded && !chkSudoSame.Checked;

                bool j = chkUseJump.Checked;
                txtJumpHost.Enabled = numJumpPort.Enabled = txtJumpUser.Enabled = rbJumpPass.Enabled = rbJumpKey.Enabled = j;
                txtJumpPass.Enabled = chkShowJumpPw.Enabled = j && rbJumpPass.Checked;
                txtJumpKeyPath.Enabled = btnJumpBrowse.Enabled = txtJumpPassphrase.Enabled = chkShowJumpPhrase.Enabled = j && rbJumpKey.Checked;
            }
            rbPassword.CheckedChanged += (_, _) => SyncUi();
            chkUseSudo.CheckedChanged += (_, _) => SyncUi();
            chkSudoSame.CheckedChanged += (_, _) => SyncUi();
            txtUser.TextChanged += (_, _) => SyncUi();
            chkUseJump.CheckedChanged += (_, _) => SyncUi();
            rbJumpPass.CheckedChanged += (_, _) => SyncUi();
            SyncUi();
            Utils.ApplyTheme(this, cfg);
        }

        private SshHostProfile BuildDraftProfile()
        {
            var p = Utils.DeepClone(ResultProfile);
            string newHost = txtHost.Text.Trim();
            int newPort = (int)numPort.Value;
            if (!string.Equals(p.Host, newHost, StringComparison.OrdinalIgnoreCase) || p.Port != newPort)
                p.TrustedHostKeyFingerprint = string.Empty;
            string newJump = txtJumpHost.Text.Trim();
            int newJumpPort = (int)numJumpPort.Value;
            if (!string.Equals(p.JumpHost, newJump, StringComparison.OrdinalIgnoreCase) || p.JumpPort != newJumpPort)
                p.TrustedJumpHostKeyFingerprint = string.Empty;

            p.Name = string.IsNullOrWhiteSpace(txtName.Text) ? newHost : txtName.Text.Trim();
            p.Host = newHost;
            p.Port = newPort;
            p.ProtectedSshPort = (int)numProtectedPort.Value;
            p.Username = string.IsNullOrWhiteSpace(txtUser.Text) ? "root" : txtUser.Text.Trim();
            p.AuthKind = rbKey.Checked ? SshAuthKind.PrivateKey : SshAuthKind.Password;
            p.EncryptedPassword = Utils.ProtectSecret(txtPass.Text);
            p.PrivateKeyPath = txtKeyPath.Text.Trim();
            p.EncryptedPassphrase = Utils.ProtectSecret(txtPassphrase.Text);
            p.UseSudo = chkUseSudo.Checked;
            p.SudoSameAsSshPassword = chkSudoSame.Checked;
            p.EncryptedSudoPassword = Utils.ProtectSecret(txtSudoPw.Text);
            p.UseJumpHost = chkUseJump.Checked;
            p.JumpHost = txtJumpHost.Text.Trim();
            p.JumpPort = (int)numJumpPort.Value;
            p.JumpUsername = string.IsNullOrWhiteSpace(txtJumpUser.Text) ? "root" : txtJumpUser.Text.Trim();
            p.JumpAuthKind = rbJumpKey.Checked ? SshAuthKind.PrivateKey : SshAuthKind.Password;
            p.JumpEncryptedPassword = Utils.ProtectSecret(txtJumpPass.Text);
            p.JumpPrivateKeyPath = txtJumpKeyPath.Text.Trim();
            p.JumpEncryptedPassphrase = Utils.ProtectSecret(txtJumpPassphrase.Text);
            return p;
        }

        private async System.Threading.Tasks.Task TestConnectionAsync(Button btn)
        {
            if (string.IsNullOrWhiteSpace(txtHost.Text)) { MessageBox.Show(this, Utils.T("Host is required.", "Cần nhập IP/Host."), "LinuxFW Controller"); return; }
            if (chkUseJump.Checked && string.IsNullOrWhiteSpace(txtJumpHost.Text)) { MessageBox.Show(this, Utils.T("Jump Host is required.", "Cần nhập IP Jump Host."), "LinuxFW Controller"); return; }
            var temp = BuildDraftProfile();

            btn.Enabled = false;
            try
            {
                using var cli = new SshLinuxFwClient();
                await cli.ConnectAsync(temp, onHostKeyChanged: (label, exp, act) =>
                {
                    bool trust = false;
                    this.Invoke((MethodInvoker)(() =>
                    {
                        trust = MessageBox.Show(this,
                            Utils.T($"WARNING: SSH Host Key changed for {label}!\n\nSaved: {exp}\nCurrent: {act}\n\nTrust new key?",
                                    $"CẢNH BÁO: Khóa SSH của {label} đã thay đổi!\n\nKhóa cũ: {exp}\nKhóa mới: {act}\n\nTin cậy khóa mới?"),
                            "LinuxFW Controller", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
                    }));
                    return trust;
                });
                ResultProfile.TrustedHostKeyFingerprint = temp.TrustedHostKeyFingerprint;
                ResultProfile.TrustedJumpHostKeyFingerprint = temp.TrustedJumpHostKeyFingerprint;
                var r = await cli.RunCommandAsync("uname -sr; (command -v nft >/dev/null 2>&1 && echo nft=ok || echo nft=missing); (command -v linuxfw >/dev/null 2>&1 && /usr/local/bin/linuxfw version || echo linuxfw=not-installed)", asRoot: true, timeoutSec: 12);
                MessageBox.Show(this, Utils.T($"SSH Connected successfully!\n\n{r.StdOut.Trim()}", $"Kết nối SSH thành công!\n\n{r.StdOut.Trim()}"), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { if (!IsDisposed) btn.Enabled = true; }
        }

        private void Save()
        {
            if (string.IsNullOrWhiteSpace(txtHost.Text)) { MessageBox.Show(this, Utils.T("Host is required.", "Cần nhập IP/Host."), "LinuxFW Controller"); return; }
            if (chkUseJump.Checked && string.IsNullOrWhiteSpace(txtJumpHost.Text)) { MessageBox.Show(this, Utils.T("Jump Host is required.", "Cần nhập IP Jump Host."), "LinuxFW Controller"); return; }
            ResultProfile = BuildDraftProfile();
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
