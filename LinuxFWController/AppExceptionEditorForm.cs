using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class AppExceptionEditorForm : Form
    {
        private readonly AppConfig Config;
        private readonly SshLinuxFwClient? Ssh;
        private readonly ComboBox cmbSubjectKind, cmbPolicyKind;
        private readonly TextBox txtTarget, txtOutTcp, txtOutUdp, txtInTcp, txtInUdp, txtSha256, txtComment;
        private readonly CheckBox chkDisabled, chkLanOnly;
        private readonly Button btnPickRemote, btnFetchSha;
        private readonly Label lblPolicyHelp;

        public AppException Result { get; }

        public AppExceptionEditorForm(AppException? existing, AppConfig cfg, SshLinuxFwClient? ssh = null)
        {
            Config = cfg;
            Ssh = ssh;
            Result = existing != null ? Utils.DeepClone(existing) : new AppException { SubjectKind = "Executable", PolicyKind = "OnlySpecifiedPorts" };
            this.Text = Utils.T("Linux App / Service Exception - LinuxFW", "Quy tắc Ứng dụng / Dịch vụ Linux");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false; this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(540, 424);

            int y = 14;
            Controls.Add(new Label { Text = Utils.T("Subject Type:", "Loại đối tượng:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbSubjectKind = new ComboBox { Location = new Point(145, y), Width = 380, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbSubjectKind.Items.AddRange(new object[] { "Executable", "Wildcard", "Service", "User", "Global" });
            cmbSubjectKind.SelectedItem = Result.SubjectKind;
            if (cmbSubjectKind.SelectedIndex < 0) cmbSubjectKind.SelectedIndex = 0;
            y += 30;

            Controls.Add(new Label { Text = Utils.T("Path / Unit / User:", "Đường dẫn / Service:"), Location = new Point(14, y + 3), AutoSize = true });
            txtTarget = new TextBox { Location = new Point(145, y), Width = 282, Text = Result.Target };
            btnPickRemote = new Button { Text = Utils.T("Browse...", "Chọn..."), Location = new Point(433, y - 1), Size = new Size(92, 25), Enabled = Ssh != null && Ssh.IsConnected };
            btnPickRemote.Click += async (_, _) => await PickFromRemoteAsync();
            y += 30;

            Controls.Add(new Label { Text = Utils.T("Policy:", "Chính sách:"), Location = new Point(14, y + 3), AutoSize = true });
            cmbPolicyKind = new ComboBox { Location = new Point(145, y), Width = 380, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbPolicyKind.Items.AddRange(new object[]
            {
                new NativeBackendItem("HardBlock", Utils.T("HardBlock (Block all IN & OUT)", "HardBlock — Chặn cứng cả Vào & Ra")),
                new NativeBackendItem("OnlySpecifiedPorts", Utils.T("OnlySpecifiedPorts (Per-direction ports)", "OnlySpecifiedPorts — Chỉ mở các cổng nhập bên dưới")),
                new NativeBackendItem("OutboundOnly", Utils.T("OutboundOnly (Allow OUT, Block IN)", "OutboundOnly — Mở hết Chiều Ra, chặn Chiều Vào")),
                new NativeBackendItem("UnrestrictedTcpUdp", Utils.T("UnrestrictedTcpUdp (Allow TCP+UDP)", "UnrestrictedTcpUdp — Mở TCP & UDP cả 2 chiều")),
                new NativeBackendItem("NoRestrictions", Utils.T("NoRestrictions (Allow All traffic)", "NoRestrictions — Không hạn chế (mọi giao thức)")),
                new NativeBackendItem("RuleList", Utils.T("RuleList (Granular IN / OUT rules)", "RuleList — Danh sách quy tắc chi tiết theo từng chiều"))
            });
            SelectPolicy(Result.PolicyKind);
            y += 27;

            lblPolicyHelp = new Label { Location = new Point(145, y), Size = new Size(380, 18), ForeColor = SystemColors.GrayText, AutoEllipsis = true };
            y += 22;

            chkLanOnly = new CheckBox { Text = Utils.T("Restrict to Local Network (LAN only)", "Chỉ cho phép trong mạng LAN"), Location = new Point(145, y), AutoSize = true, Checked = Result.RestrictToLan };
            y += 26;
            chkDisabled = new CheckBox { Text = Utils.T("Disabled (pause this rule)", "Tạm tắt quy tắc này"), Location = new Point(145, y), AutoSize = true, Checked = Result.Disabled };
            y += 28;

            Controls.Add(new Label { Text = Utils.T("⬇ In TCP Ports:", "⬇ Cổng Vào TCP:"), Location = new Point(14, y + 3), AutoSize = true });
            txtInTcp = new TextBox { Location = new Point(145, y), Width = 140, Text = Result.InTcpPorts ?? "" };
            Controls.Add(new Label { Text = Utils.T("⬇ In UDP:", "⬇ Vào UDP:"), Location = new Point(298, y + 3), AutoSize = true });
            txtInUdp = new TextBox { Location = new Point(385, y), Width = 140, Text = Result.InUdpPorts ?? "" };
            y += 30;

            Controls.Add(new Label { Text = Utils.T("⬆ Out TCP Ports:", "⬆ Cổng Ra TCP:"), Location = new Point(14, y + 3), AutoSize = true });
            txtOutTcp = new TextBox { Location = new Point(145, y), Width = 140, Text = Result.OutTcpPorts ?? "" };
            Controls.Add(new Label { Text = Utils.T("⬆ Out UDP:", "⬆ Ra UDP:"), Location = new Point(298, y + 3), AutoSize = true });
            txtOutUdp = new TextBox { Location = new Point(385, y), Width = 140, Text = Result.OutUdpPorts ?? "" };
            y += 30;

            Controls.Add(new Label { Text = Utils.T("SHA-256 Guard:", "Hash Guard (SHA-256):"), Location = new Point(14, y + 3), AutoSize = true });
            txtSha256 = new TextBox { Location = new Point(145, y), Width = 282, Text = Result.ExpectedSha256 ?? "" };
            Utils.SetPlaceholder(txtSha256, Utils.T("Optional 64-hex binary SHA-256", "Tùy chọn: mã SHA-256 (64 ký tự hex)"));
            btnFetchSha = new Button { Text = Utils.T("Fetch", "Lấy Hash"), Location = new Point(433, y - 1), Size = new Size(92, 25), Enabled = Ssh != null && Ssh.IsConnected };
            btnFetchSha.Click += async (_, _) => await FetchRemoteSha256Async();
            y += 30;

            Controls.Add(new Label { Text = Utils.T("Comment:", "Ghi chú:"), Location = new Point(14, y + 3), AutoSize = true });
            txtComment = new TextBox { Location = new Point(145, y), Width = 380, Text = Result.Comment ?? "" };
            y += 42;

            var btnOk = new Button { Text = Utils.T("Save", "Lưu"), Location = new Point(336, y), Size = new Size(90, 30) };
            btnOk.Click += (_, _) => Save();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(434, y), Size = new Size(90, 30) };
            this.AcceptButton = btnOk; this.CancelButton = btnCancel;
            Controls.AddRange(new Control[] { cmbSubjectKind, txtTarget, btnPickRemote, cmbPolicyKind, lblPolicyHelp, chkLanOnly, chkDisabled, txtOutTcp, txtOutUdp, txtInTcp, txtInUdp, txtSha256, btnFetchSha, txtComment, btnOk, btnCancel });
            cmbPolicyKind.SelectedIndexChanged += (_, _) => TogglePorts();
            cmbSubjectKind.SelectedIndexChanged += (_, _) => ToggleSubject();
            TogglePorts();
            ToggleSubject();
            Utils.ApplyTheme(this, cfg);
        }

        private void SelectPolicy(string? policyKind)
        {
            for (int i = 0; i < cmbPolicyKind.Items.Count; i++)
            {
                if (cmbPolicyKind.Items[i] is NativeBackendItem it && string.Equals(it.Value, policyKind, StringComparison.OrdinalIgnoreCase))
                {
                    cmbPolicyKind.SelectedIndex = i;
                    return;
                }
            }
            cmbPolicyKind.SelectedIndex = 1;
        }

        private string SelectedPolicyValue => (cmbPolicyKind.SelectedItem as NativeBackendItem)?.Value ?? "UnrestrictedTcpUdp";

        private void TogglePorts()
        {
            string pol = SelectedPolicyValue;
            bool en = string.Equals(pol, "OnlySpecifiedPorts", StringComparison.OrdinalIgnoreCase);
            txtOutTcp.Enabled = txtOutUdp.Enabled = txtInTcp.Enabled = txtInUdp.Enabled = en;
            lblPolicyHelp.Text = pol switch
            {
                "RuleList" => Utils.T("Use ⬇ Allow/Block IN & ⬆ Allow/Block OUT buttons or Ports tab for granular rules.", "Dùng các nút ⬇ Mở/Chặn Vào & ⬆ Mở/Chặn Ra hoặc tab Cổng để chỉnh luật chi tiết."),
                "OnlySpecifiedPorts" => Utils.T("Enter allowed port numbers/ranges per direction (e.g. 80,443 or 8000-8010).", "Nhập cổng cho phép theo từng chiều bên dưới (vd: 80,443 hoặc 8000-8010)."),
                _ => Utils.T("Preset applies immediately to all ports for this target.", "Chính sách áp dụng cho toàn bộ cổng của đối tượng theo hướng đã chọn.")
            };
        }

        private void ToggleSubject()
        {
            string kind = cmbSubjectKind.SelectedItem?.ToString() ?? "Executable";
            bool isGlobal = string.Equals(kind, "Global", StringComparison.OrdinalIgnoreCase);
            if (isGlobal) txtTarget.Text = "*";
            txtTarget.Enabled = !isGlobal;
            btnPickRemote.Enabled = Ssh != null && Ssh.IsConnected && !isGlobal;
            bool isExe = string.Equals(kind, "Executable", StringComparison.OrdinalIgnoreCase);
            txtSha256.Enabled = isExe;
            btnFetchSha.Enabled = Ssh != null && Ssh.IsConnected && isExe;
        }

        private async Task FetchRemoteSha256Async()
        {
            if (Ssh == null || !Ssh.IsConnected) return;
            string path = txtTarget.Text.Trim();
            if (string.IsNullOrEmpty(path) || path == "*")
            {
                MessageBox.Show(this, Utils.T("Enter an executable path first.", "Vui lòng nhập đường dẫn binary trước."), "LinuxFW Controller");
                return;
            }
            btnFetchSha.Enabled = false;
            try
            {
                string escaped = "'" + path.Replace("'", "'\\''") + "'";
                var r = await Ssh.RunCommandAsync($"sha256sum {escaped} 2>/dev/null | awk '{{print $1}}'", asRoot: true, timeoutSec: 10);
                string hash = (r.StdOut ?? "").Trim().ToLowerInvariant();
                if (hash.Length != 64)
                {
                    MessageBox.Show(this, Utils.T("Could not compute SHA-256 on Linux host (file not found or unreadable).", "Không tính được SHA-256 trên máy chủ Linux (không thấy file hoặc không đọc được)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
                txtSha256.Text = hash;
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Error); }
            finally { if (!IsDisposed) ToggleSubject(); }
        }

        private async Task PickFromRemoteAsync()
        {
            if (Ssh == null || !Ssh.IsConnected) return;
            string kind = cmbSubjectKind.SelectedItem?.ToString() ?? "Executable";
            Cursor old = Cursor; Cursor = Cursors.WaitCursor;
            try
            {
                var items = new List<(string Name, string Sub)>();
                if (string.Equals(kind, "Service", StringComparison.OrdinalIgnoreCase))
                {
                    var r = await Ssh.RunCommandAsync("systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | awk '{print $1, $3, $4}'", asRoot: false, timeoutSec: 12);
                    foreach (string raw in r.StdOut.Replace("\r\n", "\n").Split('\n'))
                    {
                        var fs = raw.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                        if (fs.Length >= 1 && fs[0].EndsWith(".service", StringComparison.OrdinalIgnoreCase))
                            items.Add((fs[0], fs.Length >= 3 ? $"{fs[1]} ({fs[2]})" : ""));
                    }
                }
                else if (string.Equals(kind, "User", StringComparison.OrdinalIgnoreCase))
                {
                    var r = await Ssh.RunCommandAsync("cut -d: -f1,3 /etc/passwd 2>/dev/null", asRoot: false, timeoutSec: 8);
                    foreach (string raw in r.StdOut.Replace("\r\n", "\n").Split('\n'))
                    {
                        var fs = raw.Trim().Split(':');
                        if (fs.Length >= 2) items.Add((fs[0], $"UID {fs[1]}"));
                    }
                }
                else
                {
                    var snap = await Ssh.GetConnectionsAndInterfacesAsync();
                    var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var c in snap.Connections)
                    {
                        if (!string.IsNullOrEmpty(c.ExePath) && seen.Add(c.ExePath))
                            items.Add((c.ExePath, $"{c.ProcessName} ({c.UserName})"));
                    }
                    var r = await Ssh.RunCommandAsync("for p in /proc/[0-9]*/exe; do readlink \"$p\" 2>/dev/null; done | sort -u | head -n 150", asRoot: true, timeoutSec: 10);
                    foreach (string raw in r.StdOut.Replace("\r\n", "\n").Split('\n'))
                    {
                        string p = raw.Replace(" (deleted)", "").Trim();
                        if (p.Length > 0 && seen.Add(p)) items.Add((p, "Running process"));
                    }
                }

                if (IsDisposed || items.Count == 0) return;
                Cursor = old;
                using var dlg = new Form { Text = Utils.T($"Select {kind} on Linux", $"Chọn {kind} trên Linux"), Icon = AppIcons.ShieldBlue, StartPosition = FormStartPosition.CenterParent, ClientSize = new Size(560, 380) };
                var txtFind = new TextBox { Location = new Point(10, 10), Width = 540 };
                var lv = new ListView { Location = new Point(10, 40), Size = new Size(540, 290), Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right, View = View.Details, FullRowSelect = true, GridLines = true };
                lv.Columns.Add(kind, 350); lv.Columns.Add("Info", 170);
                void Fill()
                {
                    string q = txtFind.Text.Trim();
                    lv.BeginUpdate(); lv.Items.Clear();
                    foreach (var it in items)
                        if (q.Length == 0 || it.Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 || it.Sub.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0)
                            lv.Items.Add(new ListViewItem(new[] { it.Name, it.Sub }) { Tag = it.Name });
                    lv.EndUpdate();
                }
                txtFind.TextChanged += (_, _) => Fill();
                Fill();
                var btnSel = new Button { Text = Utils.T("Select", "Chọn"), DialogResult = DialogResult.OK, Location = new Point(374, 338), Size = new Size(84, 28), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
                var btnCan = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(466, 338), Size = new Size(84, 28), Anchor = AnchorStyles.Bottom | AnchorStyles.Right };
                lv.DoubleClick += (_, _) => { if (lv.SelectedItems.Count == 1) { dlg.DialogResult = DialogResult.OK; dlg.Close(); } };
                dlg.AcceptButton = btnSel; dlg.CancelButton = btnCan;
                dlg.Controls.AddRange(new Control[] { txtFind, lv, btnSel, btnCan });
                Utils.ApplyTheme(dlg, Config, lv);
                if (dlg.ShowDialog(this) == DialogResult.OK && lv.SelectedItems.Count == 1 && lv.SelectedItems[0].Tag is string chosen)
                    txtTarget.Text = chosen;
            }
            catch (Exception ex) { if (!IsDisposed) MessageBox.Show(this, ex.Message, "LinuxFW Controller"); }
            finally { if (!IsDisposed) Cursor = old; }
        }

        private void Save()
        {
            Result.SubjectKind = cmbSubjectKind.SelectedItem?.ToString() ?? "Executable";
            Result.Target = string.IsNullOrWhiteSpace(txtTarget.Text) ? "*" : txtTarget.Text.Trim();
            Result.PolicyKind = SelectedPolicyValue;
            Result.RestrictToLan = chkLanOnly.Checked;
            Result.Disabled = chkDisabled.Checked;
            Result.OutTcpPorts = txtOutTcp.Text.Trim();
            Result.OutUdpPorts = txtOutUdp.Text.Trim();
            Result.InTcpPorts = txtInTcp.Text.Trim();
            Result.InUdpPorts = txtInUdp.Text.Trim();
            string sha = txtSha256.Text.Trim().ToLowerInvariant();
            if (sha.Length > 0 && (sha.Length != 64 || !System.Text.RegularExpressions.Regex.IsMatch(sha, "^[0-9a-f]{64}$")))
            {
                MessageBox.Show(this, Utils.T("SHA-256 must be 64 hexadecimal characters (or leave blank).", "Mã SHA-256 phải gồm đúng 64 ký tự hex (hoặc để trống)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            Result.ExpectedSha256 = string.IsNullOrEmpty(sha) ? null : sha;
            Result.Comment = txtComment.Text.Trim();
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
