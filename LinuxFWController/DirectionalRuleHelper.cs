using System;
using System.Collections.Generic;
using System.Linq;

namespace LinuxFWController
{
    internal enum RuleSourceKind
    {
        GranularRule = 0,
        AppPolicy = 1,
        LanIpRule = 2,
        PortBlocklist = 3,
        DockerContainer = 4,
        DockerDefault = 5
    }

    internal sealed class UnifiedRuleSpec
    {
        public string Name { get; set; } = string.Empty;
        public string Action { get; set; } = "Allow"; // Allow | Block
        public string Direction { get; set; } = "In"; // In | Out | InOut
        public string SubjectKind { get; set; } = "Global"; // Global | Executable | Service | Wildcard | User
        public string SubjectTarget { get; set; } = "*";
        public string IpOrSubnet { get; set; } = "*"; // * | LocalSubnet | IP/CIDR list
        public string Protocol { get; set; } = "tcp"; // tcp | udp | tcpudp | any
        public string Ports { get; set; } = "*"; // * or port list/range
        public string InterfaceName { get; set; } = string.Empty;
        public string RateLimit { get; set; } = string.Empty;
        public string NativeBackend { get; set; } = string.Empty;
        public bool Disabled { get; set; }
    }

    internal sealed class DirectionalRuleRow
    {
        public RuleSourceKind SourceKind { get; set; }
        public string AppExceptionId { get; set; } = string.Empty;
        public string GranularRuleId { get; set; } = string.Empty;
        public string LanRuleId { get; set; } = string.Empty;
        public string BlocklistPort { get; set; } = string.Empty;
        public string DockerRuleId { get; set; } = string.Empty;

        public string DisplayName { get; set; } = string.Empty;
        public string ConditionKind { get; set; } = string.Empty; // App | IP | Port | App+IP | App+Port | IP+Port | App+IP+Port
        public string Action { get; set; } = "Allow"; // Allow | Block
        public string Direction { get; set; } = "In";
        public string AppTarget { get; set; } = "*";
        public string SubjectKind { get; set; } = "Global";
        public string RemoteAddresses { get; set; } = "*";
        public string Ports { get; set; } = "*";
        public string Protocol { get; set; } = "any";
        public bool Disabled { get; set; }
        public string Note { get; set; } = string.Empty;
    }

    internal static class DirectionalRuleHelper
    {
        internal static string ComputeConditionKind(string subjectKind, string target, string ip, string ports)
        {
            if (string.Equals(subjectKind, "Docker", StringComparison.OrdinalIgnoreCase))
            {
                bool hasDPort = !string.IsNullOrWhiteSpace(ports) && ports.Trim() != "*" && !string.Equals(ports.Trim(), "any", StringComparison.OrdinalIgnoreCase);
                bool hasDIp = !string.IsNullOrWhiteSpace(ip) && ip.Trim() != "*" && !string.Equals(ip.Trim(), "any", StringComparison.OrdinalIgnoreCase) && !string.Equals(ip.Trim(), "Anywhere", StringComparison.OrdinalIgnoreCase);
                if (hasDPort && hasDIp) return "Docker+IP+Port";
                if (hasDPort) return "Docker+Port";
                if (hasDIp) return "Docker+IP";
                return "Docker";
            }
            bool hasApp = !string.Equals(subjectKind, "Global", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(target) && target.Trim() != "*";
            bool hasIp = !string.IsNullOrWhiteSpace(ip) && ip.Trim() != "*" && !string.Equals(ip.Trim(), "any", StringComparison.OrdinalIgnoreCase) && !string.Equals(ip.Trim(), "Anywhere", StringComparison.OrdinalIgnoreCase);
            bool hasPort = !string.IsNullOrWhiteSpace(ports) && ports.Trim() != "*" && !string.Equals(ports.Trim(), "any", StringComparison.OrdinalIgnoreCase);

            var parts = new List<string>();
            if (hasApp) parts.Add("App");
            if (hasIp) parts.Add("IP");
            if (hasPort) parts.Add("Port");
            return parts.Count == 0 ? "Global" : string.Join("+", parts);
        }

        internal static List<DirectionalRuleRow> ExtractRulesForDirection(LinuxFwServerConfig cfg, string direction)
        {
            bool wantIn = string.Equals(direction, "In", StringComparison.OrdinalIgnoreCase);
            var rows = new List<DirectionalRuleRow>();

            foreach (var lr in cfg.LanRules)
            {
                string act = wantIn ? lr.InboundAction : lr.OutboundAction;
                if (string.IsNullOrWhiteSpace(act) || string.Equals(act, "Default", StringComparison.OrdinalIgnoreCase))
                    continue;
                string pts = wantIn ? (lr.InboundPorts ?? "*") : (lr.OutboundPorts ?? "*");
                if (string.IsNullOrWhiteSpace(pts)) pts = "*";
                rows.Add(new DirectionalRuleRow
                {
                    SourceKind = RuleSourceKind.LanIpRule,
                    LanRuleId = lr.Id,
                    DisplayName = string.IsNullOrWhiteSpace(lr.Note) ? lr.Address : lr.Note!,
                    ConditionKind = ComputeConditionKind("Global", "*", lr.Address, pts),
                    Action = act,
                    Direction = wantIn ? "In" : "Out",
                    SubjectKind = "Global",
                    AppTarget = "*",
                    RemoteAddresses = string.IsNullOrWhiteSpace(lr.Address) ? "*" : lr.Address,
                    Ports = pts,
                    Protocol = string.IsNullOrWhiteSpace(lr.Protocol) ? "any" : lr.Protocol,
                    Disabled = !lr.Enabled,
                    Note = lr.Note ?? string.Empty
                });
            }

            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.PolicyKind == "RuleList" && ex.Rules != null)
                {
                    foreach (var gr in ex.Rules)
                    {
                        bool matchIn = string.Equals(gr.Direction, "In", StringComparison.OrdinalIgnoreCase) || string.Equals(gr.Direction, "InOut", StringComparison.OrdinalIgnoreCase);
                        bool matchOut = string.Equals(gr.Direction, "Out", StringComparison.OrdinalIgnoreCase) || string.Equals(gr.Direction, "InOut", StringComparison.OrdinalIgnoreCase);
                        if ((wantIn && !matchIn) || (!wantIn && !matchOut)) continue;

                        string pts = wantIn ? (gr.LocalPorts ?? "*") : (gr.RemotePorts ?? gr.LocalPorts ?? "*");
                        if (string.IsNullOrWhiteSpace(pts)) pts = "*";
                        string ip = string.IsNullOrWhiteSpace(gr.RemoteAddresses) ? "*" : gr.RemoteAddresses!;
                        rows.Add(new DirectionalRuleRow
                        {
                            SourceKind = RuleSourceKind.GranularRule,
                            AppExceptionId = ex.Id,
                            GranularRuleId = gr.Id,
                            DisplayName = !string.IsNullOrWhiteSpace(gr.Name) ? gr.Name! : (ex.SubjectKind == "Global" ? $"Port {pts}" : ex.Target),
                            ConditionKind = ComputeConditionKind(ex.SubjectKind, ex.Target, ip, pts),
                            Action = gr.Action,
                            Direction = gr.Direction,
                            SubjectKind = ex.SubjectKind,
                            AppTarget = ex.Target,
                            RemoteAddresses = ip,
                            Ports = pts,
                            Protocol = string.IsNullOrWhiteSpace(gr.Protocol) ? "any" : gr.Protocol,
                            Disabled = ex.Disabled || gr.Disabled,
                            Note = ex.Comment ?? string.Empty
                        });
                    }
                    continue;
                }

                // Legacy App PolicyKinds mapped cleanly per direction
                if (ex.PolicyKind == "HardBlock")
                {
                    rows.Add(MakeLegacyAppRow(ex, "Block", wantIn ? "In" : "Out", "*", "any"));
                }
                else if (ex.PolicyKind == "NoRestrictions" || ex.PolicyKind == "UnrestrictedTcpUdp")
                {
                    rows.Add(MakeLegacyAppRow(ex, "Allow", wantIn ? "In" : "Out", "*", ex.PolicyKind == "NoRestrictions" ? "any" : "tcpudp"));
                }
                else if (ex.PolicyKind == "OutboundOnly" && !wantIn)
                {
                    rows.Add(MakeLegacyAppRow(ex, "Allow", "Out", "*", "tcpudp"));
                }
                else if (ex.PolicyKind == "OnlySpecifiedPorts")
                {
                    string tcp = wantIn ? (ex.InTcpPorts ?? "") : (ex.OutTcpPorts ?? "");
                    string udp = wantIn ? (ex.InUdpPorts ?? "") : (ex.OutUdpPorts ?? "");
                    if (!string.IsNullOrWhiteSpace(tcp) || !string.IsNullOrWhiteSpace(udp))
                    {
                        string ptSummary = $"{(string.IsNullOrEmpty(tcp) ? "" : $"TCP:{tcp} ")}{(string.IsNullOrEmpty(udp) ? "" : $"UDP:{udp}")}".Trim();
                        rows.Add(MakeLegacyAppRow(ex, "Allow", wantIn ? "In" : "Out", ptSummary, (!string.IsNullOrEmpty(tcp) && !string.IsNullOrEmpty(udp)) ? "tcpudp" : (!string.IsNullOrEmpty(tcp) ? "tcp" : "udp")));
                    }
                }
            }

            if (cfg.Blocklists.EnableBlocklists && cfg.Blocklists.EnablePortBlocklist && !string.IsNullOrWhiteSpace(cfg.Blocklists.CustomBlockedPorts))
            {
                foreach (string p in cfg.Blocklists.CustomBlockedPorts!.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => s.Length > 0))
                {
                    rows.Add(new DirectionalRuleRow
                    {
                        SourceKind = RuleSourceKind.PortBlocklist,
                        BlocklistPort = p,
                        DisplayName = Utils.T($"Kernel Port Block ({p})", $"Chặn cứng Cổng ({p})"),
                        ConditionKind = "Port",
                        Action = "Block",
                        Direction = "InOut",
                        SubjectKind = "Global",
                        AppTarget = "*",
                        RemoteAddresses = "*",
                        Ports = p,
                        Protocol = "tcpudp",
                        Disabled = false,
                        Note = "Global Blocklist (IN & OUT)"
                    });
                }
            }

            foreach (var dr in cfg.DockerRules)
            {
                string pol = string.IsNullOrWhiteSpace(dr.OutboundPolicy) ? "BlockInternet" : dr.OutboundPolicy;
                bool isBlockAll = string.Equals(pol, "BlockAll", StringComparison.OrdinalIgnoreCase);
                string baseName = string.IsNullOrWhiteSpace(dr.ContainerName) ? dr.Address : $"Docker: {dr.ContainerName}";
                string targetDesc = string.IsNullOrWhiteSpace(dr.NetworkName) ? dr.Address : $"{dr.NetworkName} ({dr.Address})";
                if (string.IsNullOrWhiteSpace(targetDesc)) targetDesc = "*";

                if (!string.IsNullOrWhiteSpace(dr.BlockRemoteIps))
                {
                    rows.Add(new DirectionalRuleRow
                    {
                        SourceKind = RuleSourceKind.DockerContainer,
                        DockerRuleId = dr.Id,
                        DisplayName = $"{baseName} [Block IP]",
                        ConditionKind = "Docker+IP",
                        Action = "Block",
                        Direction = wantIn ? "In" : "Out",
                        SubjectKind = "Docker",
                        AppTarget = targetDesc,
                        RemoteAddresses = dr.BlockRemoteIps!,
                        Ports = "*",
                        Protocol = "any",
                        Disabled = !dr.Enabled,
                        Note = "Container Block Remote IP(s)"
                    });
                }
                if (!string.IsNullOrWhiteSpace(dr.AllowRemoteIps))
                {
                    rows.Add(new DirectionalRuleRow
                    {
                        SourceKind = RuleSourceKind.DockerContainer,
                        DockerRuleId = dr.Id,
                        DisplayName = $"{baseName} [Allow IP]",
                        ConditionKind = "Docker+IP",
                        Action = "Allow",
                        Direction = wantIn ? "In" : "Out",
                        SubjectKind = "Docker",
                        AppTarget = targetDesc,
                        RemoteAddresses = dr.AllowRemoteIps!,
                        Ports = "*",
                        Protocol = "any",
                        Disabled = !dr.Enabled,
                        Note = "Container Allow Remote IP(s)"
                    });
                }

                if (wantIn && !isBlockAll) continue;

                string act = string.Equals(pol, "AllowAll", StringComparison.OrdinalIgnoreCase) ? "Allow" : "Block";
                string remoteDesc = string.Equals(pol, "BlockInternet", StringComparison.OrdinalIgnoreCase) ? "Internet (Non-LAN)" : "*";
                rows.Add(new DirectionalRuleRow
                {
                    SourceKind = RuleSourceKind.DockerContainer,
                    DockerRuleId = dr.Id,
                    DisplayName = baseName,
                    ConditionKind = "Docker",
                    Action = act,
                    Direction = wantIn ? "In" : "Out",
                    SubjectKind = "Docker",
                    AppTarget = targetDesc,
                    RemoteAddresses = remoteDesc,
                    Ports = "*",
                    Protocol = "any",
                    Disabled = !dr.Enabled,
                    Note = string.IsNullOrWhiteSpace(dr.Note) ? $"Policy: {pol}" : $"{pol} — {dr.Note}"
                });
            }

            if (!wantIn && !string.IsNullOrWhiteSpace(cfg.DockerDefaultOutbound) && !string.Equals(cfg.DockerDefaultOutbound, "AllowAll", StringComparison.OrdinalIgnoreCase))
            {
                string defPol = cfg.DockerDefaultOutbound!;
                rows.Add(new DirectionalRuleRow
                {
                    SourceKind = RuleSourceKind.DockerDefault,
                    DisplayName = Utils.T("Docker Default Outbound Policy", "Chính sách Mặc định Chiều Ra Docker"),
                    ConditionKind = "Docker Default",
                    Action = "Block",
                    Direction = "Out",
                    SubjectKind = "Docker",
                    AppTarget = "docker*, br-* (All Containers)",
                    RemoteAddresses = string.Equals(defPol, "BlockInternet", StringComparison.OrdinalIgnoreCase) ? "Internet (Non-LAN)" : "*",
                    Ports = "*",
                    Protocol = "any",
                    Disabled = false,
                    Note = defPol
                });
            }

            return rows;
        }

        private static DirectionalRuleRow MakeLegacyAppRow(AppException ex, string action, string dir, string ports, string proto)
        {
            string ip = ex.RestrictToLan ? "LocalSubnet" : "*";
            return new DirectionalRuleRow
            {
                SourceKind = RuleSourceKind.AppPolicy,
                AppExceptionId = ex.Id,
                DisplayName = ex.Target,
                ConditionKind = ComputeConditionKind(ex.SubjectKind, ex.Target, ip, ports),
                Action = action,
                Direction = dir,
                SubjectKind = ex.SubjectKind,
                AppTarget = ex.Target,
                RemoteAddresses = ip,
                Ports = ports,
                Protocol = proto,
                Disabled = ex.Disabled,
                Note = ex.Comment ?? ex.PolicyKind
            };
        }

        internal static void ApplyUnifiedRule(LinuxFwServerConfig cfg, UnifiedRuleSpec spec)
        {
            string kind = string.IsNullOrWhiteSpace(spec.SubjectKind) ? "Global" : spec.SubjectKind;
            string target = string.Equals(kind, "Global", StringComparison.OrdinalIgnoreCase) ? "*" : spec.SubjectTarget.Trim();
            string ip = string.IsNullOrWhiteSpace(spec.IpOrSubnet) ? "*" : spec.IpOrSubnet.Trim();
            string ports = string.IsNullOrWhiteSpace(spec.Ports) ? "*" : spec.Ports.Trim();
            string proto = string.IsNullOrWhiteSpace(spec.Protocol) ? "any" : spec.Protocol.Trim().ToLowerInvariant();
            string dir = (spec.Direction == "In" || spec.Direction == "Out" || spec.Direction == "InOut") ? spec.Direction : "In";
            string cond = ComputeConditionKind(kind, target, ip, ports);
            string autoName = !string.IsNullOrWhiteSpace(spec.Name)
                ? spec.Name.Trim()
                : $"{spec.Action} [{dir}] {cond}: {(kind == "Global" ? ip : target)} {(ports == "*" ? "" : $":{ports}")}".Trim();

            if (string.Equals(kind, "Docker", StringComparison.OrdinalIgnoreCase))
            {
                // Docker Host-Port rule when explicit ports are provided -> route to prerouting Global GranularRule
                if (ports != "*" && !ports.Equals("any", StringComparison.OrdinalIgnoreCase))
                {
                    kind = "Global";
                    target = "*";
                    if (string.IsNullOrWhiteSpace(spec.Name))
                        autoName = $"Docker [{dir}] {(spec.SubjectTarget.Trim() == "*" ? "" : spec.SubjectTarget.Trim() + " ")}:{ports}".Trim();
                }
                else
                {
                    ParseDockerTargetAndAddress(spec.SubjectTarget, ip, out string cName, out string cAddr);
                    string outPol = string.Equals(spec.Action, "Allow", StringComparison.OrdinalIgnoreCase)
                        ? "AllowAll"
                        : ((ip.Equals("Internet", StringComparison.OrdinalIgnoreCase) || ip.Equals("WAN", StringComparison.OrdinalIgnoreCase) || ip.Equals("Non-LAN", StringComparison.OrdinalIgnoreCase))
                            ? "BlockInternet"
                            : "BlockAll");
                    cfg.DockerRules.Insert(0, new DockerContainerRule
                    {
                        Enabled = !spec.Disabled,
                        ContainerName = cName,
                        Address = cAddr,
                        OutboundPolicy = outPol,
                        Note = string.IsNullOrWhiteSpace(spec.Name) ? $"Unified rule ({outPol})" : spec.Name.Trim()
                    });
                    return;
                }
            }

            // Pure IP-only / LAN rule with no specific app & no specific port & protocol any/tcp/udp -> cleanly create LanIpRule
            if (kind == "Global" && (ports == "*" || ports.Equals("any", StringComparison.OrdinalIgnoreCase)) && ip != "*")
            {
                cfg.LanRules.Insert(0, new LanIpRule
                {
                    Enabled = !spec.Disabled,
                    Address = ip,
                    Protocol = proto == "tcpudp" ? "any" : proto,
                    InboundAction = (dir == "In" || dir == "InOut") ? spec.Action : "Default",
                    OutboundAction = (dir == "Out" || dir == "InOut") ? spec.Action : "Default",
                    NativeBackend = string.IsNullOrWhiteSpace(spec.NativeBackend) ? null : spec.NativeBackend,
                    Note = PortRuleHelper.FormatSyncedName(autoName, spec.NativeBackend, null)
                });
                return;
            }

            var existingEx = cfg.AppExceptions.FirstOrDefault(x =>
                string.Equals(x.SubjectKind, kind, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(x.Target, target, StringComparison.OrdinalIgnoreCase) &&
                x.PolicyKind == "RuleList");
            if (existingEx == null)
            {
                existingEx = new AppException
                {
                    SubjectKind = kind,
                    Target = target,
                    PolicyKind = "RuleList",
                    Rules = new List<GranularRule>(),
                    Comment = autoName
                };
                cfg.AppExceptions.Insert(0, existingEx);
            }
            existingEx.Rules ??= new List<GranularRule>();

            bool hasSpecificPort = ports != "*" && !ports.Equals("any", StringComparison.OrdinalIgnoreCase);
            string[] dirs = (dir == "InOut" && hasSpecificPort) ? new[] { "Out", "In" } : new[] { dir };
            foreach (string d in dirs)
            {
                existingEx.Rules.Insert(0, new GranularRule
                {
                    Name = PortRuleHelper.FormatSyncedName(autoName, spec.NativeBackend, null),
                    Disabled = spec.Disabled,
                    Action = spec.Action,
                    Direction = d,
                    Protocol = proto,
                    RemoteAddresses = (ip == "*" || ip.Equals("any", StringComparison.OrdinalIgnoreCase)) ? null : ip,
                    LocalPorts = d == "In" && hasSpecificPort ? ports : null,
                    RemotePorts = d == "Out" && hasSpecificPort ? ports : null,
                    InterfaceName = string.IsNullOrWhiteSpace(spec.InterfaceName) ? null : spec.InterfaceName.Trim(),
                    RateLimit = string.IsNullOrWhiteSpace(spec.RateLimit) ? null : spec.RateLimit.Trim(),
                    NativeBackend = string.IsNullOrWhiteSpace(spec.NativeBackend) ? null : spec.NativeBackend
                });
            }
        }

        internal static bool ToggleEnabled(LinuxFwServerConfig cfg, DirectionalRuleRow row)
        {
            if (row.SourceKind == RuleSourceKind.LanIpRule)
            {
                var lr = cfg.LanRules.FirstOrDefault(x => x.Id == row.LanRuleId);
                if (lr != null) { lr.Enabled = !lr.Enabled; return true; }
            }
            else if (row.SourceKind == RuleSourceKind.GranularRule)
            {
                var ex = cfg.AppExceptions.FirstOrDefault(x => x.Id == row.AppExceptionId);
                var gr = ex?.Rules?.FirstOrDefault(r => r.Id == row.GranularRuleId);
                if (gr != null) { gr.Disabled = !gr.Disabled; return true; }
            }
            else if (row.SourceKind == RuleSourceKind.AppPolicy)
            {
                var ex = cfg.AppExceptions.FirstOrDefault(x => x.Id == row.AppExceptionId);
                if (ex != null) { ex.Disabled = !ex.Disabled; return true; }
            }
            else if (row.SourceKind == RuleSourceKind.DockerContainer)
            {
                var dr = cfg.DockerRules.FirstOrDefault(x => x.Id == row.DockerRuleId);
                if (dr != null) { dr.Enabled = !dr.Enabled; return true; }
            }
            return false;
        }

        internal static bool ToggleAllowBlock(LinuxFwServerConfig cfg, DirectionalRuleRow row)
        {
            if (row.SourceKind == RuleSourceKind.LanIpRule)
            {
                var lr = cfg.LanRules.FirstOrDefault(x => x.Id == row.LanRuleId);
                if (lr == null) return false;
                bool isIn = string.Equals(row.Direction, "In", StringComparison.OrdinalIgnoreCase);
                string cur = isIn ? lr.InboundAction : lr.OutboundAction;
                string next = string.Equals(cur, "Allow", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow";
                if (isIn) lr.InboundAction = next; else lr.OutboundAction = next;
                return true;
            }
            if (row.SourceKind == RuleSourceKind.GranularRule)
            {
                var gr = cfg.AppExceptions.FirstOrDefault(x => x.Id == row.AppExceptionId)?.Rules?.FirstOrDefault(r => r.Id == row.GranularRuleId);
                if (gr == null) return false;
                gr.Action = string.Equals(gr.Action, "Allow", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow";
                return true;
            }
            if (row.SourceKind == RuleSourceKind.AppPolicy)
            {
                var ex = cfg.AppExceptions.FirstOrDefault(x => x.Id == row.AppExceptionId);
                if (ex == null) return false;
                ex.PolicyKind = ex.PolicyKind == "HardBlock" ? "NoRestrictions" : "HardBlock";
                return true;
            }
            if (row.SourceKind == RuleSourceKind.DockerContainer)
            {
                var dr = cfg.DockerRules.FirstOrDefault(x => x.Id == row.DockerRuleId);
                if (dr == null) return false;
                dr.OutboundPolicy = string.Equals(dr.OutboundPolicy, "AllowAll", StringComparison.OrdinalIgnoreCase) ? "BlockInternet" : "AllowAll";
                return true;
            }
            if (row.SourceKind == RuleSourceKind.DockerDefault)
            {
                cfg.DockerDefaultOutbound = string.Equals(cfg.DockerDefaultOutbound, "BlockAll", StringComparison.OrdinalIgnoreCase) ? "BlockInternet" : "AllowAll";
                return true;
            }
            return false;
        }

        internal static bool DeleteRule(LinuxFwServerConfig cfg, DirectionalRuleRow row)
        {
            if (row.SourceKind == RuleSourceKind.LanIpRule)
            {
                var lr = cfg.LanRules.FirstOrDefault(x => x.Id == row.LanRuleId);
                if (lr == null) return false;
                if (string.Equals(row.Direction, "In", StringComparison.OrdinalIgnoreCase)) lr.InboundAction = "Default";
                else lr.OutboundAction = "Default";
                if (string.Equals(lr.InboundAction, "Default", StringComparison.OrdinalIgnoreCase) && string.Equals(lr.OutboundAction, "Default", StringComparison.OrdinalIgnoreCase))
                    cfg.LanRules.Remove(lr);
                return true;
            }
            if (row.SourceKind == RuleSourceKind.GranularRule)
            {
                var ex = cfg.AppExceptions.FirstOrDefault(x => x.Id == row.AppExceptionId);
                if (ex?.Rules == null) return false;
                int removed = ex.Rules.RemoveAll(r => r.Id == row.GranularRuleId);
                if (ex.Rules.Count == 0 && ex.PolicyKind == "RuleList")
                    cfg.AppExceptions.Remove(ex);
                return removed > 0;
            }
            if (row.SourceKind == RuleSourceKind.AppPolicy)
            {
                return cfg.AppExceptions.RemoveAll(x => x.Id == row.AppExceptionId) > 0;
            }
            if (row.SourceKind == RuleSourceKind.PortBlocklist && !string.IsNullOrEmpty(row.BlocklistPort))
            {
                var kept = (cfg.Blocklists.CustomBlockedPorts ?? "")
                    .Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(s => s.Trim())
                    .Where(s => !string.Equals(s, row.BlocklistPort, StringComparison.OrdinalIgnoreCase));
                cfg.Blocklists.CustomBlockedPorts = string.Join(",", kept);
                return true;
            }
            if (row.SourceKind == RuleSourceKind.DockerContainer)
            {
                return cfg.DockerRules.RemoveAll(x => x.Id == row.DockerRuleId) > 0;
            }
            if (row.SourceKind == RuleSourceKind.DockerDefault)
            {
                cfg.DockerDefaultOutbound = "AllowAll";
                return true;
            }
            return false;
        }

        internal static UnifiedRuleSpec? BuildEditSpec(LinuxFwServerConfig cfg, DirectionalRuleRow row)
        {
            if (row.SourceKind == RuleSourceKind.LanIpRule)
            {
                var lr = cfg.LanRules.FirstOrDefault(x => x.Id == row.LanRuleId);
                if (lr == null) return null;
                return new UnifiedRuleSpec
                {
                    Name = lr.Note ?? string.Empty,
                    Action = row.Action,
                    Direction = row.Direction,
                    SubjectKind = "Global",
                    SubjectTarget = "*",
                    IpOrSubnet = lr.Address,
                    Protocol = string.IsNullOrWhiteSpace(lr.Protocol) ? "any" : lr.Protocol,
                    Ports = row.Ports,
                    NativeBackend = lr.NativeBackend ?? string.Empty,
                    Disabled = !lr.Enabled
                };
            }
            if (row.SourceKind == RuleSourceKind.GranularRule)
            {
                var ex = cfg.AppExceptions.FirstOrDefault(x => x.Id == row.AppExceptionId);
                var gr = ex?.Rules?.FirstOrDefault(r => r.Id == row.GranularRuleId);
                if (ex == null || gr == null) return null;
                return new UnifiedRuleSpec
                {
                    Name = gr.Name ?? string.Empty,
                    Action = gr.Action,
                    Direction = gr.Direction,
                    SubjectKind = ex.SubjectKind,
                    SubjectTarget = ex.Target,
                    IpOrSubnet = string.IsNullOrWhiteSpace(gr.RemoteAddresses) ? "*" : gr.RemoteAddresses!,
                    Protocol = string.IsNullOrWhiteSpace(gr.Protocol) ? "any" : gr.Protocol,
                    Ports = string.IsNullOrWhiteSpace(row.Ports) ? "*" : row.Ports,
                    InterfaceName = gr.InterfaceName ?? string.Empty,
                    RateLimit = gr.RateLimit ?? string.Empty,
                    NativeBackend = PortRuleHelper.ResolveGranularNativeBackend(ex, gr),
                    Disabled = ex.Disabled || gr.Disabled
                };
            }
            if (row.SourceKind == RuleSourceKind.AppPolicy)
            {
                var ex = cfg.AppExceptions.FirstOrDefault(x => x.Id == row.AppExceptionId);
                if (ex == null) return null;
                string pts = row.Ports.StartsWith("TCP:", StringComparison.OrdinalIgnoreCase)
                    ? row.Ports.Replace("TCP:", "").Replace("UDP:", "").Trim()
                    : (string.IsNullOrWhiteSpace(row.Ports) ? "*" : row.Ports);
                return new UnifiedRuleSpec
                {
                    Name = ex.Comment ?? string.Empty,
                    Action = row.Action,
                    Direction = row.Direction,
                    SubjectKind = ex.SubjectKind,
                    SubjectTarget = ex.Target,
                    IpOrSubnet = ex.RestrictToLan ? "LocalSubnet" : "*",
                    Protocol = string.IsNullOrWhiteSpace(row.Protocol) ? "tcpudp" : row.Protocol,
                    Ports = PortRuleHelper.IsValidPortSpec(pts, allowStar: true) ? pts : "*",
                    Disabled = ex.Disabled
                };
            }
            return null;
        }

        internal static void UpdateExistingRule(LinuxFwServerConfig cfg, DirectionalRuleRow row, UnifiedRuleSpec updatedSpec)
        {
            DeleteRule(cfg, row);
            ApplyUnifiedRule(cfg, updatedSpec);
        }

        private static void ParseDockerTargetAndAddress(string rawTarget, string fallbackIp, out string containerName, out string address)
        {
            string t = (rawTarget ?? string.Empty).Trim();
            int lp = t.LastIndexOf('(');
            int rp = t.LastIndexOf(')');
            if (lp >= 0 && rp > lp)
            {
                containerName = t.Substring(0, lp).Trim();
                address = t.Substring(lp + 1, rp - lp - 1).Trim();
                if (string.IsNullOrEmpty(containerName)) containerName = address;
                return;
            }
            if (DockerPortPolicyHelper.TryNormalizeIpOrCidrList(t, out string normTargetIp))
            {
                containerName = normTargetIp;
                address = normTargetIp;
                return;
            }
            containerName = t;
            address = (!string.IsNullOrWhiteSpace(fallbackIp) && DockerPortPolicyHelper.TryNormalizeIpOrCidrList(fallbackIp, out string normFallbackIp))
                ? normFallbackIp
                : "172.17.0.0/16";
        }
    }

    internal sealed class EffectiveZonePolicies
    {
        public string InboundInternet { get; set; } = ZonePolicyHelper.BlockWithExceptions;
        public string InboundLan { get; set; } = ZonePolicyHelper.BlockWithExceptions;
        public string OutboundInternet { get; set; } = ZonePolicyHelper.BlockWithExceptions;
        public string OutboundLan { get; set; } = ZonePolicyHelper.BlockWithExceptions;
    }

    internal static class ZonePolicyHelper
    {
        internal const string BlockAll = "BlockAll";
        internal const string BlockWithExceptions = "BlockWithExceptions";
        internal const string AllowAll = "AllowAll";

        private static string Normalize(string? val)
        {
            string s = (val ?? string.Empty).Trim();
            return (s == BlockAll || s == BlockWithExceptions || s == AllowAll) ? s : string.Empty;
        }

        internal static EffectiveZonePolicies Resolve(LinuxFwServerConfig cfg)
        {
            string inNet = Normalize(cfg.InboundInternetPolicy);
            string inLan = Normalize(cfg.InboundLanPolicy);
            string outNet = Normalize(cfg.OutboundInternetPolicy);
            string outLan = Normalize(cfg.OutboundLanPolicy);

            if (inNet.Length == 0)
                inNet = cfg.BlockAllInternetInbound ? BlockAll : BlockWithExceptions;
            if (inLan.Length == 0)
                inLan = cfg.BlockAllLanInbound ? BlockAll : (cfg.AllowLocalSubnet ? AllowAll : BlockWithExceptions);
            if (outNet.Length == 0)
                outNet = cfg.BlockAllInternetOutbound ? BlockAll : (string.Equals(cfg.Mode, "AllowOutgoing", StringComparison.OrdinalIgnoreCase) ? AllowAll : BlockWithExceptions);
            if (outLan.Length == 0)
                outLan = cfg.BlockAllLanOutbound ? BlockAll : (cfg.AllowLocalSubnet ? AllowAll : BlockWithExceptions);

            return new EffectiveZonePolicies
            {
                InboundInternet = inNet,
                InboundLan = inLan,
                OutboundInternet = outNet,
                OutboundLan = outLan
            };
        }

        internal static void Apply(LinuxFwServerConfig cfg, string inNet, string inLan, string outNet, string outLan)
        {
            cfg.InboundInternetPolicy = inNet;
            cfg.InboundLanPolicy = inLan;
            cfg.OutboundInternetPolicy = outNet;
            cfg.OutboundLanPolicy = outLan;

            cfg.BlockAllInternetInbound = (inNet == BlockAll);
            cfg.BlockAllLanInbound = (inLan == BlockAll);
            cfg.BlockAllInternetOutbound = (outNet == BlockAll);
            cfg.BlockAllLanOutbound = (outLan == BlockAll);
            cfg.AllowLocalSubnet = (inLan == AllowAll && outLan == AllowAll);
        }

        internal static void SetBothLanPolicies(LinuxFwServerConfig cfg, bool allowLan)
        {
            var cur = Resolve(cfg);
            string target = allowLan ? AllowAll : BlockWithExceptions;
            Apply(cfg, cur.InboundInternet, target, cur.OutboundInternet, target);
        }

        internal static string FormatShortVi(string pol, bool isInbound) => pol switch
        {
            BlockAll => isInbound ? Utils.T("BLOCK ALL (Keep SSH)", "CHẶN HẾT (Giữ SSH)") : Utils.T("BLOCK ALL (No Ex)", "CHẶN HẾT (Không NL)"),
            AllowAll => Utils.T("ALLOW (Except Block)", "MỞ (Trừ luật chặn)"),
            _ => Utils.T("Block + Exceptions", "Chặn (Có ngoại lệ)")
        };
    }
}
