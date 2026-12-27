using System;
using System.Drawing;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class LanRuleEditorForm : Form
    {
        private readonly CheckBox chkEnabled;
        private readonly TextBox txtAddr, txtInPorts, txtOutPorts, txtNote;
        private readonly ComboBox cmbProto, cmbInAction, cmbOutAction, cmbNativeBackend;

        public LanIpRule Result { get; }

        public LanRuleEditorForm(LanIpRule? existing, AppConfig cfg, HostStatusSnapshot? hostStatus = null)
        {
            Result = existing != null ? Utils.DeepClone(existing) : new LanIpRule { Enabled = true, Protocol = "any", InboundAction = "Block", OutboundAction = "Block" };
            string curNative = existing != null ? PortRuleHelper.ResolveLanNativeBackend(existing) : PortRuleHelper.ResolveDefaultNativeBackend(hostStatus);

            this.Text = Utils.T("IP / LAN Rule Editor - LinuxFW", "Cấu hình quy tắc IP / Mạng LAN - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(540, 355);

            int y = 14;
            chkEnabled = new CheckBox { Text = Utils.T("Enabled", "Đang bật quy tắc này"), Location = new Point(14, y), AutoSize = true, Checked = Result.Enabled };
            y += 30;

            Controls.Add(new Label { Text = Utils.T("IP / CIDR:", "IP / Dải mạng:"), Location = new Point(14, y + 3), AutoSize = true });
            txtAddr = new TextBox { Location = new Point(145, y), Width = 258, Text = Result.Address };
            var btnLan = new Button { Text = "LAN", Location = new Point(409, y - 1), Size = new Size(55, 25) };
            btnLan.Click += (_, _) => txtAddr.Text = "LocalSubnet";
            var btnAny = new Button { Text = "*", Location = new Point(470, y - 1), Size = new Size(55, 25) };
            btnAny.Click += (_, _) => txtAddr.Text = "*";
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Protocol:", "Giao thức:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbProto = new ComboBox { Location = new Point(145, y), Width = 140, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { "any", "tcp", "udp", "tcpudp" });
            cmbProto.SelectedItem = Result.Protocol?.ToLowerInvariant();
            if (cmbProto.SelectedIndex < 0) cmbProto.SelectedIndex = 0;
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Inbound (IN):", "Chiều Vào (IN):"), Location = new Point(14, y + 3), AutoSize = true });
            cmbInAction = new ComboBox { Location = new Point(145, y), Width = 140, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbInAction.Items.AddRange(new object[] { "Default", "Allow", "Block" });
            cmbInAction.SelectedItem = Result.InboundAction;
            if (cmbInAction.SelectedIndex < 0) cmbInAction.SelectedIndex = 0;
            Controls.Add(new Label { Text = Utils.T("Ports:", "Cổng:"), Location = new Point(295, y + 3), AutoSize = true });
            txtInPorts = new TextBox { Location = new Point(345, y), Width = 180, Text = Result.InboundPorts ?? "" };
            y += 32;

            Controls.Add(new Label { Text = Utils.T("Outbound (OUT):", "Chiều Ra (OUT):"), Location = new Point(14, y + 3), AutoSize = true });
            cmbOutAction = new ComboBox { Location = new Point(145, y), Width = 140, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbOutAction.Items.AddRange(new object[] { "Default", "Allow", "Block" });
            cmbOutAction.SelectedItem = Result.OutboundAction;
            if (cmbOutAction.SelectedIndex < 0) cmbOutAction.SelectedIndex = 0;
            Controls.Add(new Label { Text = Utils.T("Ports:", "Cổng:"), Location = new Point(295, y + 3), AutoSize = true });
            txtOutPorts = new TextBox { Location = new Point(345, y), Width = 180, Text = Result.OutboundPorts ?? "" };
            y += 34;

            Controls.Add(new Label { Text = Utils.T("Sync to UFW / FWD:", "Đồng bộ UFW / FWD:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbNativeBackend = new ComboBox { Location = new Point(145, y), Width = 380, DropDownStyle = ComboBoxStyle.DropDownList };
            PortRuleEditorForm.PopulateNativeBackendItems(cmbNativeBackend, hostStatus, curNative);
            y += 34;

            Controls.Add(new Label { Text = Utils.T("Note:", "Ghi chú:"), Location = new Point(14, y + 3), AutoSize = true });
            txtNote = new TextBox { Location = new Point(145, y), Width = 380, Text = Result.Note ?? "" };
            y += 44;

            var btnOk = new Button { Text = Utils.T("Save", "Lưu"), Location = new Point(332, y), Size = new Size(92, 30) };
            btnOk.Click += (_, _) => OnSave();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(433, y), Size = new Size(92, 30) };
            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;

            Controls.AddRange(new Control[] { chkEnabled, txtAddr, btnLan, btnAny, cmbProto, cmbInAction, txtInPorts, cmbOutAction, txtOutPorts, cmbNativeBackend, txtNote, btnOk, btnCancel });
            Utils.ApplyTheme(this, cfg);
        }

        private void OnSave()
        {
            string addr = txtAddr.Text.Trim();
            if (string.IsNullOrEmpty(addr))
            {
                MessageBox.Show(this, Utils.T("Please enter an IP, CIDR, LocalSubnet, or *.", "Vui lòng nhập IP, CIDR, LocalSubnet hoặc *."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (!PortRuleHelper.IsValidPortSpec(txtInPorts.Text, allowStar: true) || !PortRuleHelper.IsValidPortSpec(txtOutPorts.Text, allowStar: true))
            {
                MessageBox.Show(this, Utils.T("Invalid port format.", "Định dạng cổng không hợp lệ."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            string nb = (cmbNativeBackend.SelectedItem as NativeBackendItem)?.Value ?? "";
            Result.Enabled = chkEnabled.Checked;
            Result.Address = addr;
            Result.Protocol = cmbProto.SelectedItem?.ToString() ?? "any";
            Result.InboundAction = cmbInAction.SelectedItem?.ToString() ?? "Default";
            Result.InboundPorts = string.IsNullOrWhiteSpace(txtInPorts.Text) ? null : txtInPorts.Text.Trim();
            Result.OutboundAction = cmbOutAction.SelectedItem?.ToString() ?? "Default";
            Result.OutboundPorts = string.IsNullOrWhiteSpace(txtOutPorts.Text) ? null : txtOutPorts.Text.Trim();
            Result.NativeBackend = string.IsNullOrEmpty(nb) ? null : nb;
            Result.Note = PortRuleHelper.FormatSyncedName(txtNote.Text, nb, Result.Note);
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
