using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class PortRuleEditModel
    {
        public bool IsKernelBlocklist { get; set; }
        public bool Disabled { get; set; }
        public string Action { get; set; } = "Allow";
        public string SubjectKind { get; set; } = "Global";
        public string Target { get; set; } = "*";
        public string Direction { get; set; } = "In";
        public string Protocol { get; set; } = "tcp";
        public string LocalPorts { get; set; } = "";
        public string RemotePorts { get; set; } = "";
        public string RemoteAddresses { get; set; } = "";
        public string InterfaceName { get; set; } = "";
        public string RateLimit { get; set; } = "";
        public string NativeBackend { get; set; } = "";
        public string Name { get; set; } = "";
    }

    internal static class PortRuleHelper
    {
        internal static string ResolveGranularNativeBackend(AppException ex, GranularRule gr)
        {
            if (!string.Equals(ex.SubjectKind, "Global", StringComparison.OrdinalIgnoreCase))
                return string.Empty;
            if (!string.IsNullOrWhiteSpace(gr.NativeBackend))
                return gr.NativeBackend!.Trim().ToLowerInvariant();
            string hint = $"{gr.Name} {ex.Comment} {ex.Id}".ToLowerInvariant();
            bool hasUfw = hint.Contains("[ufw]") || string.Equals(ex.IDForMatch(), "ufw-imported-global", StringComparison.OrdinalIgnoreCase);
            bool hasFwd = hint.Contains("[firewalld") || string.Equals(ex.IDForMatch(), "firewalld-imported-global", StringComparison.OrdinalIgnoreCase);
            if (hasUfw && hasFwd) return "ufw+firewalld";
            if (hasUfw) return "ufw";
            if (hasFwd) return "firewalld";
            return string.Empty;
        }

        private static string IDForMatch(this AppException ex) => ex.Id ?? string.Empty;

        internal static string ResolveLanNativeBackend(LanIpRule lr)
        {
            if (!string.IsNullOrWhiteSpace(lr.NativeBackend))
                return lr.NativeBackend!.Trim().ToLowerInvariant();
            string hint = (lr.Note ?? string.Empty).ToLowerInvariant();
            bool hasUfw = hint.Contains("[ufw");
            bool hasFwd = hint.Contains("[firewalld");
            if (hasUfw && hasFwd) return "ufw+firewalld";
            if (hasUfw) return "ufw";
            if (hasFwd) return "firewalld";
            return string.Empty;
        }

        internal static string ResolveDefaultNativeBackend(HostStatusSnapshot? st)
        {
            if (st == null) return string.Empty;
            string nf = (st.NativeFirewall ?? string.Empty).ToLowerInvariant();
            bool hasUfw = st.UfwInstalled || nf.Contains("ufw");
            bool hasFwd = st.FirewalldInstalled || nf.Contains("firewalld");
            if (nf.Contains("ufw") && nf.Contains("firewalld")) return "ufw+firewalld";
            if (nf.Contains("ufw") || (hasUfw && !hasFwd)) return "ufw";
            if (nf.Contains("firewalld") || (hasFwd && !hasUfw)) return "firewalld";
            return string.Empty;
        }

        internal static string StripNativeTagPrefixes(string? text)
        {
            string s = (text ?? string.Empty).Trim();
            foreach (string p in new[] { "[UFW]", "[UFW added]", "[firewalld rich]", "[firewalld source]", "[firewalld]" })
            {
                if (s.StartsWith(p, StringComparison.OrdinalIgnoreCase))
                    s = s.Substring(p.Length).Trim();
            }
            return s;
        }

        internal static string? FormatSyncedName(string? userNote, string? nativeBackend, string? existingRawName)
        {
            string backend = (nativeBackend ?? string.Empty).Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(backend))
            {
                string clean = StripNativeTagPrefixes(userNote);
                return string.IsNullOrEmpty(clean) ? null : clean;
            }
            string raw = (userNote ?? string.Empty).Trim();
            // Preserve [firewalld] service: xxx name so backend service removal keeps exact service name
            if (backend.Contains("firewalld") && !string.IsNullOrEmpty(existingRawName) && existingRawName!.StartsWith("[firewalld] service:", StringComparison.OrdinalIgnoreCase) && string.Equals(raw, existingRawName.Trim(), StringComparison.OrdinalIgnoreCase))
                return raw;
            if (backend == "ufw" && raw.StartsWith("[UFW]", StringComparison.OrdinalIgnoreCase)) return raw;
            if (backend == "firewalld" && raw.StartsWith("[firewalld", StringComparison.OrdinalIgnoreCase)) return raw;
            string stripped = StripNativeTagPrefixes(raw);
            string tag = backend == "ufw+firewalld" ? "[UFW+firewalld]" : (backend == "ufw" ? "[UFW]" : "[firewalld]");
            return string.IsNullOrEmpty(stripped) ? tag : $"{tag} {stripped}";
        }

        internal static bool IsValidPortSpec(string? spec, bool allowStar)
        {
            if (string.IsNullOrWhiteSpace(spec)) return true;
            foreach (string raw in spec!.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = raw.Trim();
                if (t == "*")
                {
                    if (!allowStar) return false;
                    continue;
                }
                string normalized = t.Replace(':', '-');
                if (normalized.Contains('-'))
                {
                    string[] parts = normalized.Split('-');
                    if (parts.Length != 2) return false;
                    if (!int.TryParse(parts[0].Trim(), out int lo) || !int.TryParse(parts[1].Trim(), out int hi)) return false;
                    if (lo < 1 || hi > 65535 || lo > hi) return false;
                }
                else
                {
                    if (!int.TryParse(normalized, out int p) || p < 1 || p > 65535) return false;
                }
            }
            return true;
        }

        internal static bool TryValidate(PortRuleEditModel m, out string error)
        {
            string kind = (m.SubjectKind ?? "Global").Trim();
            if (!string.Equals(kind, "Global", StringComparison.OrdinalIgnoreCase))
            {
                string tgt = (m.Target ?? "").Trim();
                if (string.IsNullOrEmpty(tgt) || tgt == "*")
                {
                    error = Utils.T("Please enter an application path, systemd service, pattern, or username.", "Vui lòng nhập đường dẫn ứng dụng, service, wildcard hoặc tên user.");
                    return false;
                }
            }

            if (m.IsKernelBlocklist)
            {
                string ports = !string.IsNullOrWhiteSpace(m.LocalPorts) ? m.LocalPorts.Trim() : m.RemotePorts.Trim();
                if (string.IsNullOrWhiteSpace(ports))
                {
                    error = Utils.T("Please enter at least one port or port range (e.g. 445 or 6000-6100).", "Vui lòng nhập ít nhất một cổng hoặc dải cổng (vd: 445 hoặc 6000-6100).");
                    return false;
                }
                if (!IsValidPortSpec(ports, allowStar: false))
                {
                    error = Utils.T("Kernel blocklist requires numeric port numbers or ranges between 1 and 65535 (no '*').", "Chặn cứng tầng kernel chỉ nhận số cổng hoặc dải cổng hợp lệ từ 1 đến 65535 (không dùng '*').");
                    return false;
                }
                error = string.Empty;
                return true;
            }

            if (string.IsNullOrWhiteSpace(m.LocalPorts) && string.IsNullOrWhiteSpace(m.RemotePorts))
            {
                error = Utils.T("Please enter Local Port(s) and/or Remote Port(s).", "Vui lòng nhập Cổng nội bộ và/hoặc Cổng đích từ xa.");
                return false;
            }
            if (!IsValidPortSpec(m.LocalPorts, allowStar: true) || !IsValidPortSpec(m.RemotePorts, allowStar: true))
            {
                error = Utils.T("Invalid port format. Use 80, 80,443, 8000-8090, or *.", "Định dạng cổng không hợp lệ. Ví dụ đúng: 80 hoặc 80,443 hoặc 8000-8090 hoặc *.");
                return false;
            }
            error = string.Empty;
            return true;
        }

        internal static void ApplyEdit(LinuxFwServerConfig cfg, object? existingTag, PortRuleEditModel model)
        {
            string? existingGrId = null;
            AppException? oldEx = null;
            GranularRule? oldGr = null;
            List<string> blockedTokens = (cfg.Blocklists.CustomBlockedPorts ?? "")
                .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.Trim())
                .Where(x => x.Length > 0)
                .ToList();

            if (existingTag is ValueTuple<string, string> bp && bp.Item1 == "BLOCK_PORT")
            {
                blockedTokens.RemoveAll(x => string.Equals(x, bp.Item2, StringComparison.OrdinalIgnoreCase));
            }
            else if (existingTag is ValueTuple<string, string, string> ag && (ag.Item1 == "APP_GR" || ag.Item1 == "APP_GR_IP"))
            {
                oldEx = cfg.AppExceptions.FirstOrDefault(x => x.Id == ag.Item2);
                oldGr = oldEx?.Rules?.FirstOrDefault(r => r.Id == ag.Item3);
                existingGrId = oldGr?.Id;
            }

            if (model.IsKernelBlocklist)
            {
                if (oldEx != null && oldGr != null)
                {
                    oldEx.Rules?.Remove(oldGr);
                    if (oldEx.Rules != null && oldEx.Rules.Count == 0 && oldEx.PolicyKind == "RuleList")
                        cfg.AppExceptions.Remove(oldEx);
                }

                string rawPorts = !string.IsNullOrWhiteSpace(model.LocalPorts) ? model.LocalPorts : model.RemotePorts;
                foreach (string tok in rawPorts.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string clean = tok.Trim().Replace(':', '-');
                    if (clean.Length > 0 && !blockedTokens.Contains(clean, StringComparer.OrdinalIgnoreCase))
                        blockedTokens.Add(clean);
                }
                cfg.Blocklists.CustomBlockedPorts = string.Join(",", blockedTokens);
                return;
            }

            cfg.Blocklists.CustomBlockedPorts = string.Join(",", blockedTokens);

            string kind = string.IsNullOrWhiteSpace(model.SubjectKind) ? "Global" : model.SubjectKind.Trim();
            string target = string.Equals(kind, "Global", StringComparison.OrdinalIgnoreCase) ? "*" : model.Target.Trim();
            string? nativeBackend = string.Equals(kind, "Global", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(model.NativeBackend)
                ? model.NativeBackend.Trim().ToLowerInvariant()
                : null;

            var updated = new GranularRule
            {
                Id = string.IsNullOrWhiteSpace(existingGrId) ? Guid.NewGuid().ToString("N") : existingGrId!,
                Disabled = model.Disabled,
                Action = string.Equals(model.Action, "Block", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow",
                Direction = model.Direction == "Out" || model.Direction == "InOut" ? model.Direction : "In",
                Protocol = string.IsNullOrWhiteSpace(model.Protocol) ? "tcp" : model.Protocol.Trim().ToLowerInvariant(),
                LocalPorts = string.IsNullOrWhiteSpace(model.LocalPorts) ? null : model.LocalPorts.Trim(),
                RemotePorts = string.IsNullOrWhiteSpace(model.RemotePorts) ? null : model.RemotePorts.Trim(),
                RemoteAddresses = NormalizeAddr(model.RemoteAddresses),
                InterfaceName = string.IsNullOrWhiteSpace(model.InterfaceName) ? null : model.InterfaceName.Trim(),
                RateLimit = (string.Equals(model.Action, "Allow", StringComparison.OrdinalIgnoreCase) && string.Equals(kind, "Global", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(model.RateLimit)) ? model.RateLimit.Trim() : null,
                NativeBackend = nativeBackend,
                Name = FormatSyncedName(model.Name, nativeBackend, oldGr?.Name)
            };

            bool sameParent = oldEx != null && oldGr != null
                && string.Equals(oldEx.SubjectKind, kind, StringComparison.OrdinalIgnoreCase)
                && string.Equals(oldEx.Target, target, StringComparison.OrdinalIgnoreCase)
                && string.Equals(oldEx.PolicyKind, "RuleList", StringComparison.OrdinalIgnoreCase);

            if (sameParent && oldEx!.Rules != null && oldGr != null)
            {
                int idx = oldEx.Rules.IndexOf(oldGr);
                if (idx >= 0) { oldEx.Rules[idx] = updated; return; }
            }

            if (oldEx != null && oldGr != null)
            {
                oldEx.Rules?.Remove(oldGr);
                if (oldEx.Rules != null && oldEx.Rules.Count == 0 && oldEx.PolicyKind == "RuleList")
                    cfg.AppExceptions.Remove(oldEx);
            }

            var targetEx = cfg.AppExceptions.FirstOrDefault(x =>
                string.Equals(x.SubjectKind, kind, StringComparison.OrdinalIgnoreCase)
                && string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase)
                && string.Equals(x.PolicyKind, "RuleList", StringComparison.OrdinalIgnoreCase));
            if (targetEx == null)
            {
                targetEx = new AppException
                {
                    SubjectKind = kind,
                    Target = target,
                    PolicyKind = "RuleList",
                    Rules = new List<GranularRule>(),
                    Comment = string.Equals(kind, "Global", StringComparison.OrdinalIgnoreCase) ? "Global Port Rules" : $"Port Rules: {target}"
                };
                cfg.AppExceptions.Add(targetEx);
            }
            targetEx.Rules ??= new List<GranularRule>();
            targetEx.Rules.Add(updated);
        }

        private static string? NormalizeAddr(string? s)
        {
            string t = (s ?? "").Trim();
            if (t.Length == 0 || t == "*" || string.Equals(t, "any", StringComparison.OrdinalIgnoreCase) || string.Equals(t, "Anywhere", StringComparison.OrdinalIgnoreCase))
                return null;
            return t;
        }
    }

    internal sealed class NativeBackendItem
    {
        public string Value { get; }
        public string Label { get; }
        public NativeBackendItem(string value, string label) { Value = value; Label = label; }
        public override string ToString() => Label;
    }

    internal sealed class PortRuleEditorForm : Form
    {
        private readonly ComboBox cmbAction, cmbSubjectKind, cmbNativeBackend, cmbDirection, cmbProtocol, cmbRateLimit, cmbInterface;
        private readonly TextBox txtTarget, txtLocalPorts, txtRemotePorts, txtRemoteIp, txtName;
        private readonly CheckBox chkKernelBlocklist, chkDisabled;
        private readonly Button btnPresets, btnLan, btnAnyIp;
        private readonly Label lblPortHint;
        private readonly bool NativeOnlyMode;

        public PortRuleEditModel Result { get; }

        public PortRuleEditorForm(PortRuleEditModel? initial, IEnumerable<RemoteNetInterfaceInfo> interfaces, AppConfig cfg, bool isDuplicate = false, HostStatusSnapshot? hostStatus = null)
        {
            Result = initial ?? new PortRuleEditModel();
            NativeOnlyMode = string.Equals(hostStatus?.DaemonVersion, "Native Only", StringComparison.OrdinalIgnoreCase);
            this.Text = isDuplicate
                ? Utils.T("Duplicate Port Rule - LinuxFW", "Nhân bản quy tắc Cổng - LinuxFW")
                : Utils.T("Port Rule Editor - LinuxFW", "Cấu hình chi tiết quy tắc Cổng - LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(575, 548);

            int y = 12;

            // Group 1: Action, Scope & Native Sync
            var grpScope = new GroupBox { Text = Utils.T("Action, Scope && Native Firewall Sync", "Hành động, Phạm vi && Đồng bộ UFW / firewalld"), Location = new Point(12, y), Size = new Size(551, 166) };

            grpScope.Controls.Add(new Label { Text = Utils.T("Action:", "Hành động:"), Location = new Point(12, 26), AutoSize = true });
            cmbAction = new ComboBox { Location = new Point(150, 23), Width = 155, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbAction.Items.AddRange(new object[]
            {
                new NativeBackendItem("Allow", Utils.T("Allow (Permit)", "Cho phép (Allow)")),
                new NativeBackendItem("Block", Utils.T("Block (Drop)", "Chặn (Block)"))
            });
            cmbAction.SelectedIndex = string.Equals(Result.Action, "Block", StringComparison.OrdinalIgnoreCase) ? 1 : 0;

            chkDisabled = new CheckBox { Text = Utils.T("Disable rule (pause)", "Tạm tắt quy tắc này"), Location = new Point(322, 25), AutoSize = true, Checked = Result.Disabled };

            grpScope.Controls.Add(new Label { Text = Utils.T("Apply to:", "Áp dụng cho:"), Location = new Point(12, 56), AutoSize = true });
            cmbSubjectKind = new ComboBox { Location = new Point(150, 53), Width = 155, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbSubjectKind.Items.AddRange(new object[] { "Global", "Executable", "Service", "Wildcard", "User" });
            cmbSubjectKind.SelectedItem = Result.SubjectKind;
            if (cmbSubjectKind.SelectedIndex < 0) cmbSubjectKind.SelectedIndex = 0;

            txtTarget = new TextBox { Location = new Point(313, 53), Width = 224, Text = Result.Target };

            grpScope.Controls.Add(new Label { Text = Utils.T("Sync to UFW / FWD:", "Đồng bộ UFW / FWD:"), Location = new Point(12, 87), AutoSize = true });
            cmbNativeBackend = new ComboBox { Location = new Point(150, 84), Width = 387, DropDownStyle = ComboBoxStyle.DropDownList };
            PopulateNativeBackendItems(cmbNativeBackend, hostStatus, Result.NativeBackend);

            chkKernelBlocklist = new CheckBox
            {
                Text = Utils.T("Kernel nftables Global Port Blocklist (Block In & Out, TCP+UDP, All Apps)", "Chặn cứng tầng kernel nftables (Chiều Vào & Chiều Ra, TCP+UDP, mọi ứng dụng)"),
                Location = new Point(14, 120),
                Size = new Size(524, 34),
                Checked = Result.IsKernelBlocklist
            };

            grpScope.Controls.AddRange(new Control[] { cmbAction, chkDisabled, cmbSubjectKind, txtTarget, cmbNativeBackend, chkKernelBlocklist });
            y += 174;

            // Group 2: Direction, Protocol & Ports
            var grpPorts = new GroupBox { Text = Utils.T("Direction, Protocol && Ports", "Chiều kết nối, Giao thức && Cổng"), Location = new Point(12, y), Size = new Size(551, 174) };

            grpPorts.Controls.Add(new Label { Text = Utils.T("Direction:", "Chiều:"), Location = new Point(12, 26), AutoSize = true });
            cmbDirection = new ComboBox { Location = new Point(150, 23), Width = 155, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDirection.Items.AddRange(new object[]
            {
                new NativeBackendItem("In", Utils.T("⬇ Inbound (IN)", "⬇ Chiều Vào (IN)")),
                new NativeBackendItem("Out", Utils.T("⬆ Outbound (OUT)", "⬆ Chiều Ra (OUT)")),
                new NativeBackendItem("InOut", Utils.T("⇅ Both (IN & OUT)", "⇅ Cả 2 chiều (IN & OUT)"))
            });
            cmbDirection.SelectedIndex = string.Equals(Result.Direction, "Out", StringComparison.OrdinalIgnoreCase) ? 1
                : (string.Equals(Result.Direction, "InOut", StringComparison.OrdinalIgnoreCase) ? 2 : 0);

            grpPorts.Controls.Add(new Label { Text = Utils.T("Protocol:", "Giao thức:"), Location = new Point(314, 26), AutoSize = true });
            cmbProtocol = new ComboBox { Location = new Point(382, 23), Width = 155, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbProtocol.Items.AddRange(new object[] { "tcp", "udp", "tcpudp", "any" });
            cmbProtocol.SelectedItem = Result.Protocol?.ToLowerInvariant();
            if (cmbProtocol.SelectedIndex < 0) cmbProtocol.SelectedIndex = 0;

            grpPorts.Controls.Add(new Label { Text = Utils.T("Local Port(s):", "Cổng nội bộ (IN):"), Location = new Point(12, 56), AutoSize = true });
            txtLocalPorts = new TextBox { Location = new Point(150, 53), Width = 147, Text = Result.LocalPorts };
            Utils.SetPlaceholder(txtLocalPorts, Utils.T("Host/Listen port (IN)", "Cổng máy chủ (Chiều Vào)"));

            grpPorts.Controls.Add(new Label { Text = Utils.T("Remote Port(s):", "Cổng đích (OUT):"), Location = new Point(304, 56), AutoSize = true });
            txtRemotePorts = new TextBox { Location = new Point(406, 53), Width = 131, Text = Result.RemotePorts };
            Utils.SetPlaceholder(txtRemotePorts, Utils.T("Target port (OUT)", "Cổng đích (Chiều Ra)"));

            btnPresets = new Button { Text = Utils.T("Common Ports ▾", "Chọn nhanh cổng ▾"), Location = new Point(150, 84), Size = new Size(147, 25) };
            var ctxPresets = BuildPresetsMenu();
            btnPresets.Click += (_, _) => ctxPresets.Show(btnPresets, new Point(0, btnPresets.Height));

            grpPorts.Controls.Add(new Label { Text = Utils.T("Rate Limit:", "Giới hạn tốc độ:"), Location = new Point(12, 116), AutoSize = true });
            cmbRateLimit = new ComboBox { Location = new Point(150, 113), Width = 230, DropDownStyle = ComboBoxStyle.DropDown };
            cmbRateLimit.Items.AddRange(new object[] { "", "6/30s", "10/minute", "30/minute", "5/second", "20/second" });
            cmbRateLimit.Text = Result.RateLimit ?? "";

            lblPortHint = new Label
            {
                Text = Utils.T("Rate Limit: leave blank = unlimited; e.g. 6/30s (UFW LIMIT) or 10/minute.", "Giới hạn tốc độ: để trống = không giới hạn; vd: 6/30s (giống UFW LIMIT) hoặc 10/minute."),
                Location = new Point(12, 144),
                Size = new Size(525, 20),
                ForeColor = SystemColors.GrayText,
                AutoEllipsis = true
            };

            grpPorts.Controls.AddRange(new Control[] { cmbDirection, cmbProtocol, txtLocalPorts, txtRemotePorts, btnPresets, cmbRateLimit, lblPortHint });
            y += 182;

            // Group 3: Remote IP, Interface & Note
            var grpNet = new GroupBox { Text = Utils.T("Remote IP, Interface && Note", "IP nguồn / đích, Card mạng && Ghi chú"), Location = new Point(12, y), Size = new Size(551, 128) };

            grpNet.Controls.Add(new Label { Text = Utils.T("Remote IP / CIDR:", "IP nguồn / đích:"), Location = new Point(12, 26), AutoSize = true });
            txtRemoteIp = new TextBox { Location = new Point(150, 23), Width = 268, Text = string.IsNullOrWhiteSpace(Result.RemoteAddresses) ? "*" : Result.RemoteAddresses };
            btnLan = new Button { Text = "LAN", Location = new Point(424, 22), Size = new Size(54, 25) };
            btnLan.Click += (_, _) => txtRemoteIp.Text = "LocalSubnet";
            btnAnyIp = new Button { Text = "*", Location = new Point(483, 22), Size = new Size(54, 25) };
            btnAnyIp.Click += (_, _) => txtRemoteIp.Text = "*";

            grpNet.Controls.Add(new Label { Text = Utils.T("Interface:", "Card mạng:"), Location = new Point(12, 58), AutoSize = true });
            cmbInterface = new ComboBox { Location = new Point(150, 55), Width = 387, DropDownStyle = ComboBoxStyle.DropDown };
            cmbInterface.Items.Add(Utils.T("(All Interfaces)", "(Tất cả card mạng)"));
            foreach (var inf in interfaces)
            {
                if (!string.IsNullOrWhiteSpace(inf.Name) && !string.Equals(inf.Name, "lo", StringComparison.OrdinalIgnoreCase))
                    cmbInterface.Items.Add(inf.Name);
            }
            if (string.IsNullOrWhiteSpace(Result.InterfaceName)) cmbInterface.SelectedIndex = 0;
            else cmbInterface.Text = Result.InterfaceName;

            grpNet.Controls.Add(new Label { Text = Utils.T("Rule Name / Note:", "Tên / Ghi chú:"), Location = new Point(12, 90), AutoSize = true });
            txtName = new TextBox { Location = new Point(150, 87), Width = 387, Text = Result.Name };

            grpNet.Controls.AddRange(new Control[] { txtRemoteIp, btnLan, btnAnyIp, cmbInterface, txtName });
            y += 140;

            var btnOk = new Button { Text = Utils.T("Save Rule", "Lưu quy tắc"), Location = new Point(365, y), Size = new Size(98, 30) };
            btnOk.Click += (_, _) => OnSave();
            var btnCancel = new Button { Text = Utils.T("Cancel", "Hủy"), DialogResult = DialogResult.Cancel, Location = new Point(471, y), Size = new Size(92, 30) };
            this.AcceptButton = btnOk;
            this.CancelButton = btnCancel;

            Controls.AddRange(new Control[] { grpScope, grpPorts, grpNet, btnOk, btnCancel });

            cmbAction.SelectedIndexChanged += (_, _) => UpdateControlStates();
            cmbSubjectKind.SelectedIndexChanged += (_, _) => UpdateControlStates();
            cmbDirection.SelectedIndexChanged += (_, _) => UpdateControlStates();
            chkKernelBlocklist.CheckedChanged += (_, _) => UpdateControlStates();
            UpdateControlStates();
            Utils.ApplyTheme(this, cfg);
        }

        internal static void PopulateNativeBackendItems(ComboBox cmb, HostStatusSnapshot? st, string currentVal)
        {
            cmb.Items.Clear();
            string cur = (currentVal ?? string.Empty).Trim().ToLowerInvariant();
            string nf = (st?.NativeFirewall ?? string.Empty).ToLowerInvariant();
            bool hasUfw = st == null || st.UfwInstalled || nf.Contains("ufw") || cur.Contains("ufw");
            bool hasFwd = st == null || st.FirewalldInstalled || nf.Contains("firewalld") || cur.Contains("firewalld");
            bool nativeOnly = string.Equals(st?.DaemonVersion, "Native Only", StringComparison.OrdinalIgnoreCase);

            if (!nativeOnly || (!hasUfw && !hasFwd))
                cmb.Items.Add(new NativeBackendItem("", Utils.T("LinuxFW Only (do not write UFW/firewalld)", "Chỉ LinuxFW (không ghi vào UFW/firewalld)")));
            if (hasUfw) cmb.Items.Add(new NativeBackendItem("ufw", Utils.T("Sync with UFW (create / edit / delete in UFW)", "Đồng bộ UFW (tạo / sửa / xóa trực tiếp UFW)")));
            if (hasFwd) cmb.Items.Add(new NativeBackendItem("firewalld", Utils.T("Sync with firewalld (create / edit / delete in firewalld)", "Đồng bộ firewalld (tạo / sửa / xóa trực tiếp firewalld)")));
            if (hasUfw && hasFwd) cmb.Items.Add(new NativeBackendItem("ufw+firewalld", Utils.T("Sync with BOTH UFW & firewalld", "Đồng bộ cả UFW & firewalld")));

            for (int i = 0; i < cmb.Items.Count; i++)
            {
                if (cmb.Items[i] is NativeBackendItem it && string.Equals(it.Value, cur, StringComparison.OrdinalIgnoreCase))
                {
                    cmb.SelectedIndex = i;
                    return;
                }
            }
            cmb.SelectedIndex = 0;
        }

        private ContextMenuStrip BuildPresetsMenu()
        {
            var m = new ContextMenuStrip();
            (string Label, string Ports, string Proto, string Dir)[] items =
            {
                ("SSH (22/tcp)", "22", "tcp", "In"),
                ("HTTP (80/tcp)", "80", "tcp", "In"),
                ("HTTPS (443/tcp)", "443", "tcp", "In"),
                ("HTTP + HTTPS (80,443/tcp)", "80,443", "tcp", "In"),
                ("DNS (53/tcp+udp)", "53", "tcpudp", "Out"),
                ("MySQL / MariaDB (3306/tcp)", "3306", "tcp", "In"),
                ("PostgreSQL (5432/tcp)", "5432", "tcp", "In"),
                ("Redis (6379/tcp)", "6379", "tcp", "In"),
                ("SQL Server (1433/tcp)", "1433", "tcp", "In"),
                ("RDP (3389/tcp+udp)", "3389", "tcpudp", "In"),
                ("Web Alt / Proxy (8080,8443/tcp)", "8080,8443", "tcp", "In")
            };
            foreach (var it in items)
            {
                var cur = it;
                m.Items.Add(cur.Label, null, (_, _) =>
                {
                    if (!chkKernelBlocklist.Checked)
                    {
                        cmbDirection.SelectedIndex = cur.Dir == "Out" ? 1 : (cur.Dir == "InOut" ? 2 : 0);
                        cmbProtocol.SelectedItem = cur.Proto;
                    }
                    if (cur.Dir == "Out" && !chkKernelBlocklist.Checked)
                    {
                        txtRemotePorts.Text = cur.Ports;
                        txtLocalPorts.Text = "";
                    }
                    else
                    {
                        txtLocalPorts.Text = cur.Ports;
                        if (chkKernelBlocklist.Checked) txtRemotePorts.Text = "";
                    }
                    if (string.IsNullOrWhiteSpace(txtName.Text)) txtName.Text = cur.Label;
                });
            }
            return m;
        }

        private void UpdateControlStates()
        {
            bool isGlobal = string.Equals(cmbSubjectKind.SelectedItem?.ToString(), "Global", StringComparison.OrdinalIgnoreCase);
            string actVal = (cmbAction.SelectedItem as NativeBackendItem)?.Value ?? "Allow";
            bool isBlock = string.Equals(actVal, "Block", StringComparison.OrdinalIgnoreCase);
            string dirVal = (cmbDirection.SelectedItem as NativeBackendItem)?.Value ?? "In";

            if (isGlobal) txtTarget.Text = "*";
            cmbSubjectKind.Enabled = !NativeOnlyMode;
            if (NativeOnlyMode && !isGlobal) cmbSubjectKind.SelectedIndex = 0;
            txtTarget.Enabled = !isGlobal && !chkKernelBlocklist.Checked;

            chkKernelBlocklist.Enabled = !NativeOnlyMode && isBlock && isGlobal;
            if (!chkKernelBlocklist.Enabled && chkKernelBlocklist.Checked)
                chkKernelBlocklist.Checked = false;

            bool kb = chkKernelBlocklist.Checked;
            cmbNativeBackend.Enabled = isGlobal && !kb;
            if (!cmbNativeBackend.Enabled && cmbNativeBackend.Items.Count > 0)
                cmbNativeBackend.SelectedIndex = 0;

            if (kb)
            {
                cmbDirection.SelectedIndex = 2;
                cmbProtocol.SelectedItem = "tcpudp";
                txtRemotePorts.Text = "";
                txtRemoteIp.Text = "*";
                if (cmbInterface.Items.Count > 0) cmbInterface.SelectedIndex = 0;
            }

            cmbDirection.Enabled = !kb;
            cmbProtocol.Enabled = !kb;
            txtRemotePorts.Enabled = !kb;
            cmbRateLimit.Enabled = !kb && isGlobal && !isBlock;
            if (!cmbRateLimit.Enabled) cmbRateLimit.Text = "";
            txtRemoteIp.Enabled = !kb;
            btnLan.Enabled = !kb;
            btnAnyIp.Enabled = !kb;
            cmbInterface.Enabled = !kb;
            chkDisabled.Enabled = !kb;
            txtName.Enabled = !kb;

            lblPortHint.Text = kb
                ? Utils.T("Kernel Blocklist blocks Local Port(s) on BOTH Inbound & Outbound.", "Chặn cứng kernel sẽ chặn Cổng nội bộ ở cả Chiều Vào & Chiều Ra.")
                : dirVal switch
                {
                    "In" => Utils.T("⬇ Inbound: enter server listening port in 'Local Port(s)' (leave Remote Port blank).", "⬇ Chiều Vào: nhập cổng mở trên máy chủ vào ô 'Cổng nội bộ (IN)', bỏ trống Cổng đích."),
                    "Out" => Utils.T("⬆ Outbound: enter destination port in 'Remote Port(s)' (leave Local Port blank).", "⬆ Chiều Ra: nhập cổng dịch vụ cần gọi ra vào ô 'Cổng đích (OUT)', bỏ trống Cổng nội bộ."),
                    _ => Utils.T("⇅ Both: applies to Local Port (IN) and Remote Port (OUT). Leave Rate Limit blank if unlimited.", "⇅ Cả 2 chiều: áp dụng theo Cổng nội bộ (IN) / Cổng đích (OUT). Rate limit trống = không giới hạn.")
                };
        }

        private void OnSave()
        {
            string ifTxt = cmbInterface.SelectedIndex == 0 ? "" : cmbInterface.Text.Trim();
            string nativeVal = (cmbNativeBackend.SelectedItem as NativeBackendItem)?.Value ?? "";
            var model = new PortRuleEditModel
            {
                IsKernelBlocklist = chkKernelBlocklist.Checked,
                Disabled = chkDisabled.Checked,
                Action = (cmbAction.SelectedItem as NativeBackendItem)?.Value ?? "Allow",
                SubjectKind = cmbSubjectKind.SelectedItem?.ToString() ?? "Global",
                Target = txtTarget.Text.Trim(),
                Direction = (cmbDirection.SelectedItem as NativeBackendItem)?.Value ?? "In",
                Protocol = cmbProtocol.SelectedItem?.ToString() ?? "tcp",
                LocalPorts = txtLocalPorts.Text.Trim(),
                RemotePorts = txtRemotePorts.Text.Trim(),
                RemoteAddresses = txtRemoteIp.Text.Trim(),
                InterfaceName = ifTxt,
                RateLimit = cmbRateLimit.Text.Trim(),
                NativeBackend = nativeVal,
                Name = txtName.Text.Trim()
            };

            if (!PortRuleHelper.TryValidate(model, out string err))
            {
                MessageBox.Show(this, err, "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            Result.IsKernelBlocklist = model.IsKernelBlocklist;
            Result.Disabled = model.Disabled;
            Result.Action = model.Action;
            Result.SubjectKind = model.SubjectKind;
            Result.Target = model.Target;
            Result.Direction = model.Direction;
            Result.Protocol = model.Protocol;
            Result.LocalPorts = model.LocalPorts;
            Result.RemotePorts = model.RemotePorts;
            Result.RemoteAddresses = model.RemoteAddresses;
            Result.InterfaceName = model.InterfaceName;
            Result.RateLimit = model.RateLimit;
            Result.NativeBackend = model.NativeBackend;
            Result.Name = model.Name;
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
