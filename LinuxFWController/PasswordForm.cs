using System;
using System.Drawing;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class PasswordForm : Form
    {
        private readonly TextBox txtPass;
        public string EnteredPassword => txtPass.Text;

        public PasswordForm(AppConfig cfg)
        {
            this.Text = Utils.T("Unlock LinuxFW Controller", "Mở khóa LinuxFW Controller");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(340, 120);

            Controls.Add(new Label { Text = Utils.T("Enter password to unlock:", "Nhập mật khẩu để mở khóa:"), Location = new Point(14, 14), AutoSize = true });
            txtPass = new TextBox { Location = new Point(14, 38), Width = 310, UseSystemPasswordChar = true };
            var chkShow = new CheckBox { Text = Utils.T("Show", "Hiện"), Location = new Point(14, 80), AutoSize = true };
            chkShow.CheckedChanged += (_, _) => txtPass.UseSystemPasswordChar = !chkShow.Checked;
            var btnOk = new Button { Text = Utils.T("Unlock", "Mở khóa"), DialogResult = DialogResult.OK, Location = new Point(144, 76), Size = new Size(86, 28) };
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(238, 76), Size = new Size(86, 28) };
            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;
            Controls.AddRange(new Control[] { txtPass, chkShow, btnOk, btnCancel });
            Utils.ApplyTheme(this, cfg);
        }
    }
}
