using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class UnifiedRuleEditorForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient? Ssh;
        private readonly TextBox txtName, txtAppTarget, txtIp, txtPorts, txtIface, txtRate;
        private readonly ComboBox cmbAction, cmbDir, cmbAppKind, cmbProto, cmbNative;
        private readonly CheckBox chkDisabled;
        private readonly Button btnBrowseApp;
        private readonly Label lblPreview;

        public UnifiedRuleSpec Result { get; private set; } = new();

        public UnifiedRuleEditorForm(string defaultDirection, AppConfig cfg, SshLinuxFwClient? ssh, HostStatusSnapshot? hostStatus = null, UnifiedRuleSpec? existing = null)
        {
            Config = cfg;
            Ssh = ssh;

            bool isEdit = existing != null;
            string initDir = existing?.Direction ?? defaultDirection;
            bool isIn = string.Equals(initDir, "In", StringComparison.OrdinalIgnoreCase);
            this.Text = isEdit
                ? Utils.T("Edit Rule (App / IP / Port) - LinuxFW", "Sửa Quy tắc (App / IP / Port)")
                : (isIn
                    ? Utils.T("New Inbound Rule (App / IP / Port) - LinuxFW", "Thêm Quy tắc Chiều Vào (App / IP / Port)")
                    : Utils.T("New Outbound Rule (App / IP / Port) - LinuxFW", "Thêm Quy tắc Chiều Ra (App / IP / Port)"));
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(580, 466);

            int y = 14;
            Controls.Add(new Label { Text = Utils.T("Rule Name (opt):", "Tên quy tắc (tùy chọn):"), Location = new Point(14, y + 3), AutoSize = true });
            txtName = new TextBox { Location = new Point(165, y), Width = 400 };
            Utils.SetPlaceholder(txtName, Utils.T("Auto-generated if blank (e.g. Allow Nginx LAN 443)", "Tự tạo tên nếu để trống"));
            y += 30;

            Controls.Add(new Label { Text = Utils.T("Action / Direction:", "Hành động / Chiều:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbAction = new ComboBox { Location = new Point(165, y), Width = 145, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAction.Items.AddRange(new object[] { "Allow", "Block" });
            cmbAction.SelectedIndex = 0;

            cmbDir = new ComboBox { Location = new Point(318, y), Width = 247, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDir.Items.AddRange(new object[]
            {
                Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (Inbound)"),
                Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (Outbound)"),
                Utils.T("⇅ Both (IN && OUT)", "⇅ Cả 2 chiều (IN && OUT)")
            });
            cmbDir.SelectedIndex = isIn ? 0 : 1;
            y += 34;

            // Condition 1: App / Service
            var grpApp = new GroupBox { Text = Utils.T("1. Application / Service Condition (Optional)", "1. Điều kiện Ứng dụng / Dịch vụ (Tùy chọn)"), Location = new Point(14, y), Size = new Size(552, 86) };
            grpApp.Controls.Add(new Label { Text = Utils.T("Target Type:", "Loại đối tượng:"), Location = new Point(12, 24), AutoSize = true });
            cmbAppKind = new ComboBox { Location = new Point(150, 21), Width = 185, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAppKind.Items.AddRange(new object[]
            {
                Utils.T("Any App / Global (*)", "Mọi ứng dụng (*)"),
                Utils.T("Executable Path (/...)", "Đường dẫn App (/usr/bin/...)"),
                Utils.T("Systemd Service (*.service)", "Dịch vụ systemd (*.service)"),
                Utils.T("Wildcard Path (...*)", "Đường dẫn Wildcard (/usr/lib/*)"),
                Utils.T("Docker Container / Bridge", "Docker Container / Bridge IP")
            });
            cmbAppKind.SelectedIndex = 0;

            btnBrowseApp = new Button { Text = Utils.T("Pick App / Docker...", "Chọn App / Docker..."), Location = new Point(344, 20), Size = new Size(194, 24), Enabled = ssh != null && ssh.IsConnected };
            btnBrowseApp.Click += async (_, _) => await PickRunningAppAsync();

            grpApp.Controls.Add(new Label { Text = Utils.T("App / Service:", "Đường dẫn / Tên:"), Location = new Point(12, 54), AutoSize = true });
            txtAppTarget = new TextBox { Location = new Point(150, 51), Width = 388, Text = "*", Enabled = false };
            Utils.SetPlaceholder(txtAppTarget, Utils.T("/usr/bin/app, nginx.service, or container (172.17.0.2)", "/usr/bin/app, nginx.service hoặc container (172.17.0.2)"));
            cmbAppKind.SelectedIndexChanged += (_, _) =>
            {
                bool isGlobal = cmbAppKind.SelectedIndex == 0;
                txtAppTarget.Enabled = !isGlobal;
                if (isGlobal) txtAppTarget.Text = "*";
                else if (txtAppTarget.Text.Trim() == "*") txtAppTarget.Text = string.Empty;
                UpdatePreview();
            };
            grpApp.Controls.AddRange(new Control[] { cmbAppKind, btnBrowseApp, txtAppTarget });
            y += 94;

            // Condition 2: IP / Subnet
            var grpIp = new GroupBox { Text = Utils.T("2. IP Address / Network Condition (Optional)", "2. Điều kiện Địa chỉ IP / Mạng LAN (Tùy chọn)"), Location = new Point(14, y), Size = new Size(552, 62) };
            grpIp.Controls.Add(new Label { Text = Utils.T("Remote IP / CIDR:", "IP / Dải mạng:"), Location = new Point(12, 26), AutoSize = true });
            txtIp = new TextBox { Location = new Point(150, 23), Width = 200, Text = "*" };
            Utils.SetPlaceholder(txtIp, "*, LocalSubnet, Internet, 172.16.10.143");
            var btnNet = new Button { Text = "Net", Location = new Point(356, 22), Size = new Size(52, 25) };
            btnNet.Click += (_, _) => txtIp.Text = "Internet";
            var btnLan = new Button { Text = "LAN", Location = new Point(414, 22), Size = new Size(58, 25) };
            btnLan.Click += (_, _) => txtIp.Text = "LocalSubnet";
            var btnAnyIp = new Button { Text = "*", Location = new Point(478, 22), Size = new Size(60, 25) };
            btnAnyIp.Click += (_, _) => txtIp.Text = "*";
            grpIp.Controls.AddRange(new Control[] { txtIp, btnNet, btnLan, btnAnyIp });
            y += 70;

            // Condition 3: Protocol & Ports
            var grpPort = new GroupBox { Text = Utils.T("3. Protocol && Port Condition (Optional)", "3. Điều kiện Giao thức && Cổng (Tùy chọn)"), Location = new Point(14, y), Size = new Size(552, 62) };
            grpPort.Controls.Add(new Label { Text = Utils.T("Proto / Ports:", "Giao thức / Cổng:"), Location = new Point(12, 26), AutoSize = true });
            cmbProto = new ComboBox { Location = new Point(150, 23), Width = 115, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProto.Items.AddRange(new object[] { "tcp", "udp", "tcpudp", "any" });
            cmbProto.SelectedIndex = 0;
            txtPorts = new TextBox { Location = new Point(272, 23), Width = 202, Text = "*" };
            Utils.SetPlaceholder(txtPorts, "*, 80,443, 7655, 8000-8010");
            var btnAnyPort = new Button { Text = "*", Location = new Point(478, 22), Size = new Size(60, 25) };
            btnAnyPort.Click += (_, _) => txtPorts.Text = "*";
            grpPort.Controls.AddRange(new Control[] { cmbProto, txtPorts, btnAnyPort });
            y += 70;

            // Extra options
            Controls.Add(new Label { Text = Utils.T("Interface / Rate:", "Card mạng / Giới hạn:"), Location = new Point(14, y + 3), AutoSize = true });
            txtIface = new TextBox { Location = new Point(165, y), Width = 190 };
            Utils.SetPlaceholder(txtIface, Utils.T("Interface (opt, e.g. eth0)", "Card mạng (tùy chọn)"));
            txtRate = new TextBox { Location = new Point(362, y), Width = 204 };
            Utils.SetPlaceholder(txtRate, Utils.T("Rate limit (opt, e.g. 10/m)", "Giới hạn (tùy chọn, vd 10/m)"));
            y += 30;

            Controls.Add(new Label { Text = Utils.T("Sync to UFW / FWD:", "Đồng bộ UFW / FWD:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbNative = new ComboBox { Location = new Point(165, y), Width = 270, DropDownStyle = ComboBoxStyle.DropDownList };
            PortRuleEditorForm.PopulateNativeBackendItems(cmbNative, hostStatus, PortRuleHelper.ResolveDefaultNativeBackend(hostStatus));
            chkDisabled = new CheckBox { Text = Utils.T("Create Disabled", "Tạo ở trạng thái Tắt"), Location = new Point(445, y + 3), AutoSize = true };
            y += 32;

            lblPreview = new Label { Location = new Point(14, y), Size = new Size(552, 20), AutoEllipsis = true };
            y += 26;

            var btnSave = new Button { Text = Utils.T("Save Rule", "Lưu Quy tắc"), Location = new Point(364, y), Size = new Size(100, 32), Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnSave.Click += (_, _) => OnSave();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(470, y), Size = new Size(96, 32) };
            this.AcceptButton = btnSave;
            this.CancelButton = btnCancel;

            foreach (var c in new[] { cmbAction, cmbDir, cmbProto }) c.SelectedIndexChanged += (_, _) => UpdatePreview();
            foreach (var t in new[] { txtName, txtAppTarget, txtIp, txtPorts }) t.TextChanged += (_, _) => UpdatePreview();

            Controls.AddRange(new Control[] { txtName, cmbAction, cmbDir, grpApp, grpIp, grpPort, txtIface, txtRate, cmbNative, chkDisabled, lblPreview, btnSave, btnCancel });
            if (existing != null)
            {
                txtName.Text = existing.Name;
                int actIdx = cmbAction.FindStringExact(existing.Action);
                if (actIdx >= 0) cmbAction.SelectedIndex = actIdx;
                cmbDir.SelectedIndex = existing.Direction == "InOut" ? 2 : (string.Equals(existing.Direction, "Out", StringComparison.OrdinalIgnoreCase) ? 1 : 0);
                cmbAppKind.SelectedIndex = existing.SubjectKind switch
                {
                    "Executable" => 1,
                    "Service" => 2,
                    "Wildcard" => 3,
                    "Docker" => 4,
                    _ => 0
                };
                txtAppTarget.Text = string.IsNullOrWhiteSpace(existing.SubjectTarget) ? "*" : existing.SubjectTarget;
                txtIp.Text = string.IsNullOrWhiteSpace(existing.IpOrSubnet) ? "*" : existing.IpOrSubnet;
                int pIdx = cmbProto.FindStringExact(string.IsNullOrWhiteSpace(existing.Protocol) ? "any" : existing.Protocol);
                if (pIdx >= 0) cmbProto.SelectedIndex = pIdx;
                txtPorts.Text = string.IsNullOrWhiteSpace(existing.Ports) ? "*" : existing.Ports;
                txtIface.Text = existing.InterfaceName;
                txtRate.Text = existing.RateLimit;
                chkDisabled.Checked = existing.Disabled;
                if (!string.IsNullOrWhiteSpace(existing.NativeBackend))
                {
                    for (int i = 0; i < cmbNative.Items.Count; i++)
                    {
                        if (cmbNative.Items[i] is NativeBackendItem nb && string.Equals(nb.Value, existing.NativeBackend, StringComparison.OrdinalIgnoreCase))
                        {
                            cmbNative.SelectedIndex = i;
                            break;
                        }
                    }
                }
            }
            Utils.ApplyTheme(this, cfg);
            UpdatePreview();
        }

        private async Task PickRunningAppAsync()
        {
            if (Ssh == null || !Ssh.IsConnected) return;
            try
            {
                var snapTask = Ssh.GetConnectionsAndInterfacesAsync();
                var docTask = Ssh.GetDockerBindingsAsync();
                await Task.WhenAll(snapTask, docTask);
                if (IsDisposed || Disposing) return;
                var snap = snapTask.Result;
                var dockers = docTask.Result;

                using var picker = new Form
                {
                    Text = Utils.T("Select Running App, Service, or Docker Container", "Chọn Ứng dụng, Dịch vụ hoặc Container Docker"),
                    Icon = AppIcons.ShieldBlue,
                    FormBorderStyle = FormBorderStyle.Sizable,
                    StartPosition = FormStartPosition.CenterParent,
                    ClientSize = new Size(660, 380)
                };
                var lv = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true };
                lv.Columns.Add(Utils.T("Type", "Loại"), 145);
                lv.Columns.Add(Utils.T("Name / Container", "Tên / Container"), 135);
                lv.Columns.Add(Utils.T("Executable / IP / Port", "Đường dẫn / IP / Cổng"), 220);
                lv.Columns.Add(Utils.T("Service / Bridge", "Dịch vụ / Bridge"), 135);

                foreach (var d in dockers.GroupBy(x => x.ContainerName).Select(g => g.First()))
                {
                    string ip = string.IsNullOrWhiteSpace(d.ContainerIP) ? "-" : d.ContainerIP;
                    lv.Items.Add(new ListViewItem(new[]
                    {
                        Utils.T("Docker Container", "Docker Container"),
                        d.ContainerName,
                        ip,
                        d.NetworkName ?? ""
                    }) { Tag = ("DOCKER_CONT", d.ContainerName, d.ContainerIP, d.Protocol) });
                }
                foreach (var d in dockers.Where(x => x.HostPort > 0))
                {
                    lv.Items.Add(new ListViewItem(new[]
                    {
                        Utils.T("Docker Host Port", "Docker Cổng Host"),
                        d.ContainerName,
                        $"{d.HostIP}:{d.HostPort}->{d.ContainerPort}",
                        d.Protocol
                    }) { Tag = ("DOCKER_PORT", d.ContainerName, d.HostPort.ToString(), d.Protocol) });
                }

                var candidates = snap.Connections
                    .Select(c => new
                    {
                        Exe = c.ExePath?.Trim() ?? string.Empty,
                        Unit = c.ServiceUnit?.Trim() ?? string.Empty,
                        Name = c.ProcessName?.Trim() ?? string.Empty
                    })
                    .Where(x => !string.IsNullOrEmpty(x.Exe) || !string.IsNullOrEmpty(x.Unit))
                    .Distinct()
                    .OrderBy(x => x.Name)
                    .ToList();
                foreach (var it in candidates)
                {
                    lv.Items.Add(new ListViewItem(new[]
                    {
                        Utils.T("App / Service", "Ứng dụng / Dịch vụ"),
                        it.Name,
                        it.Exe,
                        it.Unit
                    }) { Tag = ("APP", it.Name, it.Exe, it.Unit) });
                }

                var btnUse = new Button { Text = Utils.T("Select", "Chọn"), Dock = DockStyle.Bottom, Height = 32 };
                btnUse.Click += (_, _) => { picker.DialogResult = DialogResult.OK; picker.Close(); };
                lv.DoubleClick += (_, _) => { picker.DialogResult = DialogResult.OK; picker.Close(); };
                picker.Controls.AddRange(new Control[] { lv, btnUse });
                Utils.ApplyTheme(picker, Config, lv);
                if (picker.ShowDialog(this) == DialogResult.OK && lv.SelectedItems.Count == 1 && lv.SelectedItems[0].Tag is ValueTuple<string, string, string, string> sel)
                {
                    if (sel.Item1 == "DOCKER_CONT")
                    {
                        cmbAppKind.SelectedIndex = 4;
                        txtAppTarget.Text = string.IsNullOrWhiteSpace(sel.Item3) ? sel.Item2 : $"{sel.Item2} ({sel.Item3})";
                        txtPorts.Text = "*";
                        cmbDir.SelectedIndex = 1; // Outbound container rule
                    }
                    else if (sel.Item1 == "DOCKER_PORT")
                    {
                        cmbAppKind.SelectedIndex = 0; // Global prerouting host-port rule
                        cmbDir.SelectedIndex = 0; // Inbound host port
                        txtPorts.Text = sel.Item3;
                        int pIdx = cmbProto.FindStringExact(sel.Item4);
                        if (pIdx >= 0) cmbProto.SelectedIndex = pIdx;
                        if (string.IsNullOrWhiteSpace(txtName.Text)) txtName.Text = $"Docker: {sel.Item2}";
                    }
                    else if (!string.IsNullOrEmpty(sel.Item3))
                    {
                        cmbAppKind.SelectedIndex = 1;
                        txtAppTarget.Text = sel.Item3;
                    }
                    else if (!string.IsNullOrEmpty(sel.Item4))
                    {
                        cmbAppKind.SelectedIndex = 2;
                        txtAppTarget.Text = sel.Item4;
                    }
                }
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "LinuxFW Controller"); }
        }

        private string SelectedSubjectKind => cmbAppKind.SelectedIndex switch
        {
            1 => "Executable",
            2 => "Service",
            3 => "Wildcard",
            4 => "Docker",
            _ => "Global"
        };

        private string SelectedDirection => cmbDir.SelectedIndex switch
        {
            1 => "Out",
            2 => "InOut",
            _ => "In"
        };

        private void UpdatePreview()
        {
            string cond = DirectionalRuleHelper.ComputeConditionKind(SelectedSubjectKind, txtAppTarget.Text, txtIp.Text, txtPorts.Text);
            string act = cmbAction.SelectedItem?.ToString() ?? "Allow";
            string dir = SelectedDirection;
            string proto = cmbProto.SelectedItem?.ToString() ?? "tcp";
            lblPreview.Text = Utils.T(
                $"Preview: [{act} | {dir}] Type={cond} | App={txtAppTarget.Text.Trim()} | IP={txtIp.Text.Trim()} | Port={txtPorts.Text.Trim()}/{proto}",
                $"Xem trước: [{act} | {dir}] Loại={cond} | App={txtAppTarget.Text.Trim()} | IP={txtIp.Text.Trim()} | Cổng={txtPorts.Text.Trim()}/{proto}");
        }

        private void OnSave()
        {
            string kind = SelectedSubjectKind;
            string tgt = kind == "Global" ? "*" : txtAppTarget.Text.Trim();
            if (kind != "Global" && (string.IsNullOrEmpty(tgt) || tgt == "*"))
            {
                MessageBox.Show(this, Utils.T("Enter an executable path, systemd service, or wildcard.", "Vui lòng nhập đường dẫn App, service hoặc wildcard."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            string ip = string.IsNullOrWhiteSpace(txtIp.Text) ? "*" : txtIp.Text.Trim();
            string ports = string.IsNullOrWhiteSpace(txtPorts.Text) ? "*" : txtPorts.Text.Trim();
            if (!PortRuleHelper.IsValidPortSpec(ports, allowStar: true))
            {
                MessageBox.Show(this, Utils.T("Invalid port format (use e.g. 80,443, 8000-8010, or *).", "Định dạng cổng không hợp lệ (vd: 80,443, 8000-8010 hoặc *)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (kind == "Global" && (ip == "*" || ip.Equals("any", StringComparison.OrdinalIgnoreCase)) && (ports == "*" || ports.Equals("any", StringComparison.OrdinalIgnoreCase)))
            {
                MessageBox.Show(this, Utils.T("Specify at least one condition: Application, IP/Subnet, or Port.", "Vui lòng chọn ít nhất 1 điều kiện: Ứng dụng, IP/Mạng LAN hoặc Cổng (Port)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            Result = new UnifiedRuleSpec
            {
                Name = txtName.Text.Trim(),
                Action = cmbAction.SelectedItem?.ToString() ?? "Allow",
                Direction = SelectedDirection,
                SubjectKind = kind,
                SubjectTarget = tgt,
                IpOrSubnet = ip,
                Protocol = cmbProto.SelectedItem?.ToString() ?? "tcp",
                Ports = ports,
                InterfaceName = txtIface.Text.Trim(),
                RateLimit = txtRate.Text.Trim(),
                NativeBackend = (cmbNative.SelectedItem as NativeBackendItem)?.Value ?? "",
                Disabled = chkDisabled.Checked
            };
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
