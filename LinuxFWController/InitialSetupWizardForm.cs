using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal sealed class InitialSetupOptions
    {
        public bool AllowLocalSubnet { get; set; }
        public bool AllowAdminSshIp { get; set; }
        public bool AllowSshDaemon { get; set; } = true;
        public bool AllowStandardDns { get; set; } = true;
        public bool AllowMdnsLlmnr { get; set; }
        public bool AllowNtp { get; set; }
        public bool AllowDhcp { get; set; }
        public bool AllowPackageManagers { get; set; }
        public bool EnablePortBlocklist { get; set; } = true;
        public string CustomInboundTcpPorts { get; set; } = string.Empty;
        public string CustomInboundUdpPorts { get; set; } = string.Empty;
        public string DockerDefaultOutbound { get; set; } = "AllowAll";
    }

    internal static class InitialSetupHelper
    {
        internal static readonly string[] ManagedAppIds =
        {
            "sys-sshd", "sys-ssh-service", "sys-dns-resolved", "sys-timesyncd",
            "sys-chronyd", "sys-networkmanager", "sys-apt-http", "sys-apt-https",
            "sys-dnf-python", "wizard-custom-in-ports"
        };

        internal static InitialSetupOptions ReadFromConfig(LinuxFwServerConfig cfg)
        {
            cfg ??= new LinuxFwServerConfig();
            var lanRules = cfg.LanRules ?? new List<LanIpRule>();
            var appExs = cfg.AppExceptions ?? new List<AppException>();
            var blocklists = cfg.Blocklists ?? new DaemonBlocklistConfig();

            var opts = new InitialSetupOptions
            {
                AllowLocalSubnet = cfg.AllowLocalSubnet,
                AllowAdminSshIp = lanRules.Any(r => r != null && r.Id == "wizard-admin-ssh-ip" && r.Enabled),
                AllowSshDaemon = appExs.Any(e => e != null && !e.Disabled && (e.Id == "sys-sshd" || e.Id == "sys-ssh-service")),
                EnablePortBlocklist = blocklists.EnableBlocklists && blocklists.EnablePortBlocklist,
                DockerDefaultOutbound = string.IsNullOrEmpty(cfg.DockerDefaultOutbound) ? "AllowAll" : cfg.DockerDefaultOutbound!
            };

            var dns = appExs.FirstOrDefault(e => e != null && !e.Disabled && e.Id == "sys-dns-resolved");
            if (dns != null)
            {
                string udp = dns.OutUdpPorts ?? string.Empty;
                opts.AllowStandardDns = udp.Contains("53") || (dns.OutTcpPorts ?? "").Contains("53");
                opts.AllowMdnsLlmnr = udp.Contains("5353") || udp.Contains("5355");
            }
            else
            {
                opts.AllowStandardDns = false;
                opts.AllowMdnsLlmnr = false;
            }

            opts.AllowNtp = appExs.Any(e => e != null && !e.Disabled && (e.Id == "sys-timesyncd" || e.Id == "sys-chronyd"));
            opts.AllowDhcp = appExs.Any(e => e != null && !e.Disabled && e.Id == "sys-networkmanager");
            opts.AllowPackageManagers = appExs.Any(e => e != null && !e.Disabled && (e.Id == "sys-apt-http" || e.Id == "sys-apt-https" || e.Id == "sys-dnf-python"));

            var customEx = appExs.FirstOrDefault(e => e != null && !e.Disabled && e.Id == "wizard-custom-in-ports");
            var customRules = customEx?.Rules ?? new List<GranularRule>();
            opts.CustomInboundTcpPorts = customRules.FirstOrDefault(r => r != null && !r.Disabled && string.Equals(r.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))?.LocalPorts ?? string.Empty;
            opts.CustomInboundUdpPorts = customRules.FirstOrDefault(r => r != null && !r.Disabled && string.Equals(r.Protocol, "udp", StringComparison.OrdinalIgnoreCase))?.LocalPorts ?? string.Empty;
            return opts;
        }

        internal static void ApplySelections(LinuxFwServerConfig cfg, InitialSetupOptions opt, string? sshClientIp = null)
        {
            cfg.AllowLocalSubnet = opt.AllowLocalSubnet;

            cfg.LanRules.RemoveAll(r => r.Id == "wizard-admin-ssh-ip");
            if (opt.AllowAdminSshIp && !string.IsNullOrWhiteSpace(sshClientIp))
            {
                cfg.LanRules.Insert(0, new LanIpRule
                {
                    Id = "wizard-admin-ssh-ip",
                    Enabled = true,
                    Address = sshClientIp!.Trim(),
                    Protocol = "any",
                    InboundAction = "Allow",
                    OutboundAction = "Allow",
                    Note = "Admin SSH Client IP (Wizard)"
                });
            }

            var managedSet = new HashSet<string>(ManagedAppIds, StringComparer.OrdinalIgnoreCase);
            cfg.AppExceptions.RemoveAll(e => managedSet.Contains(e.Id));

            var sys = new List<AppException>();
            if (opt.AllowSshDaemon)
            {
                sys.Add(new AppException { Id = "sys-sshd", SubjectKind = "Service", Target = "sshd.service", PolicyKind = "NoRestrictions", Comment = "Anti-Lockout OpenSSH Service" });
                sys.Add(new AppException { Id = "sys-ssh-service", SubjectKind = "Service", Target = "ssh.service", PolicyKind = "NoRestrictions", Comment = "Anti-Lockout OpenSSH (Debian/Ubuntu)" });
            }
            if (opt.AllowStandardDns || opt.AllowMdnsLlmnr)
            {
                var udpPorts = new List<string>();
                if (opt.AllowStandardDns) udpPorts.Add("53");
                if (opt.AllowMdnsLlmnr) { udpPorts.Add("5353"); udpPorts.Add("5355"); }
                sys.Add(new AppException
                {
                    Id = "sys-dns-resolved",
                    SubjectKind = "Service",
                    Target = "systemd-resolved.service",
                    PolicyKind = "OnlySpecifiedPorts",
                    OutTcpPorts = opt.AllowStandardDns ? "53,853" : "",
                    OutUdpPorts = string.Join(",", udpPorts),
                    Comment = opt.AllowMdnsLlmnr ? "Systemd DNS + LAN mDNS/LLMNR" : "Systemd DNS Resolver (53,853)"
                });
            }
            if (opt.AllowNtp)
            {
                sys.Add(new AppException { Id = "sys-timesyncd", SubjectKind = "Service", Target = "systemd-timesyncd.service", PolicyKind = "OnlySpecifiedPorts", OutUdpPorts = "123", Comment = "NTP Time Sync" });
                sys.Add(new AppException { Id = "sys-chronyd", SubjectKind = "Service", Target = "chronyd.service", PolicyKind = "OnlySpecifiedPorts", OutUdpPorts = "123", Comment = "Chrony NTP Client" });
            }
            if (opt.AllowDhcp)
            {
                sys.Add(new AppException { Id = "sys-networkmanager", SubjectKind = "Service", Target = "NetworkManager.service", PolicyKind = "OnlySpecifiedPorts", OutUdpPorts = "67,68,546,547", InUdpPorts = "68,546", Comment = "DHCP Client / NetworkManager" });
            }
            if (opt.AllowPackageManagers)
            {
                sys.Add(new AppException { Id = "sys-apt-http", SubjectKind = "Executable", Target = "/usr/lib/apt/methods/http", PolicyKind = "OnlySpecifiedPorts", OutTcpPorts = "80,443", Comment = "APT Package Manager HTTP" });
                sys.Add(new AppException { Id = "sys-apt-https", SubjectKind = "Executable", Target = "/usr/lib/apt/methods/https", PolicyKind = "OnlySpecifiedPorts", OutTcpPorts = "443", Comment = "APT Package Manager HTTPS" });
                sys.Add(new AppException { Id = "sys-dnf-python", SubjectKind = "Executable", Target = "/usr/bin/dnf", PolicyKind = "OnlySpecifiedPorts", OutTcpPorts = "80,443", Comment = "DNF Package Manager (Oracle Linux)" });
            }

            string customTcp = (opt.CustomInboundTcpPorts ?? string.Empty).Trim();
            string customUdp = (opt.CustomInboundUdpPorts ?? string.Empty).Trim();
            if (!string.IsNullOrEmpty(customTcp) || !string.IsNullOrEmpty(customUdp))
            {
                var rules = new List<GranularRule>();
                if (!string.IsNullOrEmpty(customTcp))
                    rules.Add(new GranularRule { Id = "wizard-in-tcp", Name = "Wizard Inbound TCP Ports", Action = "Allow", Direction = "In", Protocol = "tcp", LocalPorts = customTcp });
                if (!string.IsNullOrEmpty(customUdp))
                    rules.Add(new GranularRule { Id = "wizard-in-udp", Name = "Wizard Inbound UDP Ports", Action = "Allow", Direction = "In", Protocol = "udp", LocalPorts = customUdp });
                sys.Add(new AppException
                {
                    Id = "wizard-custom-in-ports",
                    SubjectKind = "Global",
                    Target = "*",
                    PolicyKind = "RuleList",
                    Rules = rules,
                    Comment = $"Wizard Inbound ({(customTcp.Length > 0 ? $"TCP:{customTcp} " : "")}{(customUdp.Length > 0 ? $"UDP:{customUdp}" : "")})".Trim()
                });
            }

            cfg.AppExceptions.InsertRange(0, sys);
            cfg.DockerDefaultOutbound = string.IsNullOrWhiteSpace(opt.DockerDefaultOutbound) ? "AllowAll" : opt.DockerDefaultOutbound;
            if (opt.EnablePortBlocklist)
            {
                cfg.Blocklists.EnableBlocklists = true;
                cfg.Blocklists.EnablePortBlocklist = true;
                if (string.IsNullOrWhiteSpace(cfg.Blocklists.CustomBlockedPorts))
                    cfg.Blocklists.CustomBlockedPorts = BlocklistSyncHelper.DefaultMalwarePorts;
            }
            else
            {
                cfg.Blocklists.EnablePortBlocklist = false;
            }
        }
    }

    internal sealed class InitialSetupWizardForm : Form
    {
        private readonly CheckBox chkAllowLan, chkAllowSshIp, chkSshDaemon, chkDns, chkMdnsLlmnr, chkNtp, chkDhcp, chkPkgMgr, chkBlockPorts;
        private readonly ComboBox cmbDockerDefault;
        private readonly TextBox txtCustomPorts, txtCustomUdpPorts;
        private readonly Label lblLiveSummary;
        private readonly int SshPort;

        public InitialSetupOptions ResultOptions { get; private set; }

        public InitialSetupWizardForm(LinuxFwServerConfig currentCfg, AppConfig uiCfg, string? sshClientIp, int sshPort)
        {
            var initial = InitialSetupHelper.ReadFromConfig(currentCfg);
            ResultOptions = initial;
            SshPort = sshPort;

            this.Text = Utils.T("LinuxFW Startup Firewall Wizard (TinyWall Style)", "Thiết lập Cổng & Mạng mặc định khi bật LinuxFW");
            this.Icon = AppIcons.ShieldBlue;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.StartPosition = FormStartPosition.CenterParent;
            this.ClientSize = new Size(620, 568);

            var lblIntro = new Label
            {
                Text = Utils.T(
                    $"Default-Deny Mode: LinuxFW blocks unmatched Inbound & Outbound traffic (including LAN by default), while Protected SSH Port {sshPort}/tcp stays safe.\nChoose which default ports and essential services to open now:",
                    $"Chế độ Chặn mặc định (TinyWall): LinuxFW chặn toàn bộ Vào & Ra chưa có rule (kể cả LAN mặc định TẮT), riêng cổng SSH {sshPort}/tcp luôn được bảo vệ.\nChọn các cổng / dịch vụ mặc định bạn muốn mở ngay:"),
                Location = new Point(14, 12),
                Size = new Size(592, 42)
            };

            var grpLan = new GroupBox { Text = Utils.T("LAN & Admin Access (Default: OFF)", "Mạng LAN & Quyền Quản trị (Mặc định: TẮT)"), Location = new Point(14, 60), Size = new Size(592, 86) };
            chkAllowLan = new CheckBox
            {
                Text = Utils.T("Allow entire Local Network / LAN subnets IN & OUT (AllowLocalSubnet)", "Mở toàn bộ dải mạng LAN nội bộ Chiều Vào & Chiều Ra (không khuyến nghị nếu LAN công cộng)"),
                Location = new Point(12, 22),
                AutoSize = true,
                Checked = initial.AllowLocalSubnet
            };
            string ipLabel = string.IsNullOrWhiteSpace(sshClientIp)
                ? Utils.T("(SSH client IP not detected)", "(chưa nhận diện được IP SSH)")
                : sshClientIp!;
            chkAllowSshIp = new CheckBox
            {
                Text = Utils.T($"Allow ONLY current Admin SSH IP ({ipLabel}) on all ports", $"Chỉ mở riêng IP máy quản trị SSH hiện tại ({ipLabel}) cho mọi cổng"),
                Location = new Point(12, 50),
                AutoSize = true,
                Enabled = !string.IsNullOrWhiteSpace(sshClientIp),
                Checked = initial.AllowAdminSshIp && !string.IsNullOrWhiteSpace(sshClientIp)
            };
            grpLan.Controls.AddRange(new Control[] { chkAllowLan, chkAllowSshIp });

            var grpSys = new GroupBox { Text = Utils.T("Optional OS Services & Outbound Ports", "Dịch vụ Hệ thống & Cổng Chiều Ra mặc định"), Location = new Point(14, 154), Size = new Size(592, 186) };
            chkSshDaemon = new CheckBox { Text = Utils.T("OpenSSH Daemon (sshd.service / ssh.service — recommended anti-lockout)", "Dịch vụ OpenSSH (sshd.service / ssh.service — khuyên bật tránh mất SSH)"), Location = new Point(12, 22), AutoSize = true, Checked = initial.AllowSshDaemon };
            chkDns = new CheckBox { Text = Utils.T("Standard DNS Outbound (systemd-resolved: TCP/UDP 53, DoT TCP 853)", "DNS chuẩn Chiều Ra (systemd-resolved: TCP/UDP 53, DoT TCP 853)"), Location = new Point(12, 48), AutoSize = true, Checked = initial.AllowStandardDns };
            chkMdnsLlmnr = new CheckBox { Text = Utils.T("LAN mDNS / LLMNR Discovery (UDP 5353, 5355 — leave OFF on VPS/servers)", "mDNS / LLMNR trong LAN (UDP 5353, 5355 — nên TẮT trên VPS/Server)"), Location = new Point(12, 74), AutoSize = true, Checked = initial.AllowMdnsLlmnr };
            chkNtp = new CheckBox { Text = Utils.T("NTP Time Sync (chronyd / systemd-timesyncd: UDP 123 Outbound)", "Đồng bộ giờ NTP (chronyd / timesyncd: UDP 123 Chiều Ra)"), Location = new Point(12, 100), AutoSize = true, Checked = initial.AllowNtp };
            chkDhcp = new CheckBox { Text = Utils.T("DHCP Client (NetworkManager: UDP 67, 68, 546, 547 — needed for dynamic IP)", "Cấp IP động DHCP (UDP 67, 68, 546, 547 — bỏ qua nếu server dùng IP tĩnh)"), Location = new Point(12, 126), AutoSize = true, Checked = initial.AllowDhcp };
            chkPkgMgr = new CheckBox { Text = Utils.T("OS Package Updates (apt / dnf: TCP 80, 443 Outbound)", "Cập nhật gói hệ thống apt / dnf (TCP 80, 443 Chiều Ra)"), Location = new Point(12, 152), AutoSize = true, Checked = initial.AllowPackageManagers };
            grpSys.Controls.AddRange(new Control[] { chkSshDaemon, chkDns, chkMdnsLlmnr, chkNtp, chkDhcp, chkPkgMgr });

            var grpExtra = new GroupBox { Text = Utils.T("Additional Ports, Docker & Blocklist", "Cổng dịch vụ mở thêm, Docker & Blocklist"), Location = new Point(14, 348), Size = new Size(592, 138) };
            grpExtra.Controls.Add(new Label { Text = Utils.T("Open Inbound TCP:", "Mở thêm Cổng Vào TCP:"), Location = new Point(12, 24), AutoSize = true });
            txtCustomPorts = new TextBox { Location = new Point(170, 21), Width = 152, Text = initial.CustomInboundTcpPorts };
            Utils.SetPlaceholder(txtCustomPorts, "80,443");

            grpExtra.Controls.Add(new Label { Text = Utils.T("Inbound UDP:", "Cổng Vào UDP:"), Location = new Point(330, 24), AutoSize = true });
            txtCustomUdpPorts = new TextBox { Location = new Point(422, 21), Width = 156, Text = initial.CustomInboundUdpPorts };
            Utils.SetPlaceholder(txtCustomUdpPorts, "443,51820");

            grpExtra.Controls.Add(new Label { Text = Utils.T("Docker Outbound Default:", "Mặc định Docker gọi ra:"), Location = new Point(12, 56), AutoSize = true });
            cmbDockerDefault = new ComboBox { Location = new Point(185, 53), Width = 392, DropDownStyle = ComboBoxStyle.DropDownList };
            cmbDockerDefault.Items.AddRange(new object[]
            {
                new NativeBackendItem("AllowAll", Utils.T("AllowAll (Permit container outbound unless blocked)", "AllowAll — Cho phép Container ra ngoài trừ rule Chặn")),
                new NativeBackendItem("BlockInternet", Utils.T("BlockInternet (Keep LAN bridge, block container Internet)", "BlockInternet — Chặn Container ra Internet (giữ LAN)")),
                new NativeBackendItem("BlockAll", Utils.T("BlockAll (Isolate all unconfigured containers)", "BlockAll — Cô lập hoàn toàn Container chưa có rule"))
            });
            SelectDockerDefault(initial.DockerDefaultOutbound);

            chkBlockPorts = new CheckBox
            {
                Text = Utils.T("Hard-block sensitive ports IN & OUT (23, 135-139, 445, 1900, 4444, 31337)", "Chặn cứng cổng nhạy cảm Vào & Ra (23, 135-139, 445, 1900, 4444, 31337)"),
                Location = new Point(12, 86),
                AutoSize = true,
                Checked = initial.EnablePortBlocklist
            };
            grpExtra.Controls.AddRange(new Control[] { txtCustomPorts, txtCustomUdpPorts, cmbDockerDefault, chkBlockPorts });

            lblLiveSummary = new Label { Location = new Point(14, 494), Size = new Size(592, 20), AutoEllipsis = true };

            var btnStrict = new Button { Text = Utils.T("TinyWall Strict", "Siêu chặt (TinyWall)"), Location = new Point(14, 522), Size = new Size(138, 30) };
            btnStrict.Click += (_, _) =>
            {
                chkAllowLan.Checked = false;
                chkAllowSshIp.Checked = false;
                chkSshDaemon.Checked = true;
                chkDns.Checked = false;
                chkMdnsLlmnr.Checked = false;
                chkNtp.Checked = false;
                chkDhcp.Checked = false;
                chkPkgMgr.Checked = false;
                chkBlockPorts.Checked = true;
                UpdateLiveSummary();
            };

            var btnStd = new Button { Text = Utils.T("Server Recommended", "Khuyên dùng (Server)"), Location = new Point(158, 522), Size = new Size(146, 30) };
            btnStd.Click += (_, _) =>
            {
                chkAllowLan.Checked = false;
                chkSshDaemon.Checked = true;
                chkDns.Checked = true;
                chkMdnsLlmnr.Checked = false;
                chkNtp.Checked = true;
                chkDhcp.Checked = false;
                chkPkgMgr.Checked = true;
                chkBlockPorts.Checked = true;
                UpdateLiveSummary();
            };

            var btnApply = new Button { Text = Utils.T("Apply && Enable", "Áp dụng && Bật"), Location = new Point(386, 522), Size = new Size(124, 30), Image = AppIcons.AddBitmap, TextImageRelation = TextImageRelation.ImageBeforeText };
            btnApply.Click += (_, _) => OnApply();
            var btnKeep = new Button { Text = Utils.T("Skip (Keep Strict)", "Bỏ qua (Giữ chặt)"), DialogResult = DialogResult.Cancel, Location = new Point(516, 522), Size = new Size(90, 30) };
            this.AcceptButton = btnApply;
            this.CancelButton = btnKeep;

            foreach (var c in new[] { chkAllowLan, chkAllowSshIp, chkSshDaemon, chkDns, chkMdnsLlmnr, chkNtp, chkDhcp, chkPkgMgr, chkBlockPorts })
                c.CheckedChanged += (_, _) => UpdateLiveSummary();
            txtCustomPorts.TextChanged += (_, _) => UpdateLiveSummary();
            txtCustomUdpPorts.TextChanged += (_, _) => UpdateLiveSummary();
            cmbDockerDefault.SelectedIndexChanged += (_, _) => UpdateLiveSummary();

            Controls.AddRange(new Control[] { lblIntro, grpLan, grpSys, grpExtra, lblLiveSummary, btnStrict, btnStd, btnApply, btnKeep });
            Utils.ApplyTheme(this, uiCfg);
            UpdateLiveSummary();
        }

        private void UpdateLiveSummary()
        {
            var openList = new List<string> { $"SSH:{SshPort}" };
            if (chkDns.Checked) openList.Add("DNS:53,853");
            if (chkMdnsLlmnr.Checked) openList.Add("mDNS/LLMNR");
            if (chkNtp.Checked) openList.Add("NTP:123");
            if (chkDhcp.Checked) openList.Add("DHCP");
            if (chkPkgMgr.Checked) openList.Add("APT/DNF");
            if (!string.IsNullOrWhiteSpace(txtCustomPorts.Text)) openList.Add($"TCP:{txtCustomPorts.Text.Trim()}");
            if (!string.IsNullOrWhiteSpace(txtCustomUdpPorts.Text)) openList.Add($"UDP:{txtCustomUdpPorts.Text.Trim()}");
            string lan = chkAllowLan.Checked ? Utils.T("LAN: Open", "LAN: Mở") : (chkAllowSshIp.Checked ? Utils.T("LAN: Admin IP", "LAN: Chỉ IP Admin") : Utils.T("LAN: Blocked", "LAN: Chặn"));
            string doc = (cmbDockerDefault.SelectedItem as NativeBackendItem)?.Value ?? "AllowAll";
            lblLiveSummary.Text = Utils.T($"Summary: {lan} | Docker: {doc} | Open: {string.Join(", ", openList)}", $"Tóm tắt: {lan} | Docker: {doc} | Mở: {string.Join(", ", openList)}");
        }

        private void SelectDockerDefault(string? val)
        {
            for (int i = 0; i < cmbDockerDefault.Items.Count; i++)
            {
                if (cmbDockerDefault.Items[i] is NativeBackendItem it && string.Equals(it.Value, val, StringComparison.OrdinalIgnoreCase))
                {
                    cmbDockerDefault.SelectedIndex = i;
                    return;
                }
            }
            cmbDockerDefault.SelectedIndex = 0;
        }

        private void OnApply()
        {
            string cp = txtCustomPorts.Text.Trim();
            string cpUdp = txtCustomUdpPorts.Text.Trim();
            if ((cp.Length > 0 && !PortRuleHelper.IsValidPortSpec(cp, allowStar: false))
                || (cpUdp.Length > 0 && !PortRuleHelper.IsValidPortSpec(cpUdp, allowStar: false)))
            {
                MessageBox.Show(this, Utils.T("Invalid port format (use e.g. 80,443 or 8000-8010).", "Định dạng cổng không hợp lệ (vd: 80,443 hoặc 8000-8010)."), "LinuxFW Controller", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            ResultOptions = new InitialSetupOptions
            {
                AllowLocalSubnet = chkAllowLan.Checked,
                AllowAdminSshIp = chkAllowSshIp.Checked,
                AllowSshDaemon = chkSshDaemon.Checked,
                AllowStandardDns = chkDns.Checked,
                AllowMdnsLlmnr = chkMdnsLlmnr.Checked,
                AllowNtp = chkNtp.Checked,
                AllowDhcp = chkDhcp.Checked,
                AllowPackageManagers = chkPkgMgr.Checked,
                EnablePortBlocklist = chkBlockPorts.Checked,
                CustomInboundTcpPorts = cp,
                CustomInboundUdpPorts = cpUdp,
                DockerDefaultOutbound = (cmbDockerDefault.SelectedItem as NativeBackendItem)?.Value ?? "AllowAll"
            };
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
