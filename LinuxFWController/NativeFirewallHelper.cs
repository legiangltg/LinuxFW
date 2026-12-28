using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace LinuxFWController
{
    internal sealed class NativeProbeResult
    {
        public HostStatusSnapshot Snapshot { get; set; } = new();
        public bool UfwActive { get; set; }
        public bool FirewalldActive { get; set; }
        public bool FirewalldEnabled { get; set; }
        public string RawUfwAdded { get; set; } = string.Empty;
        public string RawFirewalldAll { get; set; } = string.Empty;
    }

    internal static class NativeFirewallHelper
    {
        internal const string ProbeScript =
            "echo '===OS==='; " +
            "(. /etc/os-release 2>/dev/null && printf '%s|%s\\n' \"${PRETTY_NAME:-Linux}\" \"${ID:-linux}\") || uname -sr; " +
            "uname -r; " +
            "(getenforce 2>/dev/null || (command -v aa-enabled >/dev/null 2>&1 && aa-enabled >/dev/null 2>&1 && echo 'AppArmor') || echo 'Disabled'); " +
            "echo '===UFW==='; " +
            "(command -v ufw >/dev/null 2>&1 && echo 'HAS_UFW=1' || echo 'HAS_UFW=0'); " +
            "LC_ALL=C ufw status numbered 2>/dev/null || true; " +
            "echo '===UFW_ADDED==='; " +
            "LC_ALL=C ufw show added 2>/dev/null || true; " +
            "echo '===FWD==='; " +
            "(command -v firewall-cmd >/dev/null 2>&1 && echo 'HAS_FWD=1' || (command -v firewall-offline-cmd >/dev/null 2>&1 && echo 'HAS_FWD=1' || echo 'HAS_FWD=0')); " +
            "(firewall-cmd --state >/dev/null 2>&1 && echo 'FWD_ACTIVE=1' || echo 'FWD_ACTIVE=0'); " +
            "(systemctl is-enabled firewalld 2>/dev/null || true); " +
            "(LC_ALL=C firewall-cmd --list-all 2>/dev/null || LC_ALL=C firewall-offline-cmd --list-all 2>/dev/null || true)";

        internal const string RawInspectScript =
            "echo '=== UFW STATUS ==='; LC_ALL=C ufw status verbose 2>/dev/null || echo '(ufw not installed)'; " +
            "echo ''; echo '=== UFW ADDED ==='; LC_ALL=C ufw show added 2>/dev/null || true; " +
            "echo ''; echo '=== FIREWALLD ==='; (LC_ALL=C firewall-cmd --list-all 2>/dev/null || LC_ALL=C firewall-offline-cmd --list-all 2>/dev/null || echo '(firewalld not installed)'); " +
            "echo ''; echo '=== DOCKER ==='; docker ps 2>/dev/null || true";

        internal static string RecommendNativeBackend(string? distroId)
        {
            string d = (distroId ?? string.Empty).Trim().ToLowerInvariant();
            if (d == "ol" || d == "rhel" || d == "centos" || d == "rocky" || d == "almalinux" || d == "fedora")
                return "firewalld";
            return "ufw";
        }

        internal static List<string> BuildEnableCommands(bool hasUfw, bool hasFwd, int sshPort)
        {
            int port = sshPort >= 1 && sshPort <= 65535 ? sshPort : 22;
            var cmds = new List<string>();
            if (hasUfw)
            {
                cmds.Add($"ufw allow {port}/tcp");
                cmds.Add("ufw --force enable");
            }
            if (hasFwd)
            {
                cmds.Add("(systemctl enable firewalld 2>/dev/null || true)");
                cmds.Add("systemctl start firewalld");
                if (port == 22)
                    cmds.Add("(firewall-cmd --permanent --add-service=ssh 2>/dev/null || firewall-cmd --permanent --add-port=22/tcp)");
                else
                    cmds.Add($"firewall-cmd --permanent --add-port={port}/tcp");
                cmds.Add("firewall-cmd --reload");
            }
            return cmds;
        }

        internal static List<string> BuildInstallAndEnableCommands(string backend, int sshPort, bool enableAfterInstall = true)
        {
            int port = sshPort >= 1 && sshPort <= 65535 ? sshPort : 22;
            string b = (backend ?? "ufw").Trim().ToLowerInvariant();
            var cmds = new List<string>();

            if (b == "firewalld")
            {
                cmds.Add(
                    "(command -v firewall-cmd >/dev/null 2>&1) || " +
                    "(command -v dnf >/dev/null 2>&1 && dnf install -y firewalld) || " +
                    "(command -v yum >/dev/null 2>&1 && yum install -y firewalld) || " +
                    "(command -v apt-get >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y firewalld)");
                if (enableAfterInstall)
                    cmds.AddRange(BuildEnableCommands(hasUfw: false, hasFwd: true, port));
            }
            else
            {
                cmds.Add(
                    "(command -v ufw >/dev/null 2>&1) || " +
                    "(command -v apt-get >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y ufw) || " +
                    "(command -v dnf >/dev/null 2>&1 && dnf install -y ufw) || " +
                    "(command -v yum >/dev/null 2>&1 && yum install -y ufw)");
                if (enableAfterInstall)
                    cmds.AddRange(BuildEnableCommands(hasUfw: true, hasFwd: false, port));
            }
            return cmds;
        }

        private static readonly Regex UfwStatusRx = new(@"^\[\s*\d+\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+?)(?:\s+#\s*(.*))?$", RegexOptions.Compiled);
        private static readonly Regex RichPortRx = new(@"port=""([^""]+)""\s+protocol=""([^""]+)""", RegexOptions.Compiled);
        private static readonly Regex RichSrcRx = new(@"source\s+address=""([^""]+)""", RegexOptions.Compiled);

        private static readonly Dictionary<string, (string Port, string Proto)[]> BuiltinFwdServices = new(StringComparer.OrdinalIgnoreCase)
        {
            ["ssh"] = new[] { ("22", "tcp") },
            ["http"] = new[] { ("80", "tcp") },
            ["https"] = new[] { ("443", "tcp") },
            ["cockpit"] = new[] { ("9090", "tcp") },
            ["dhcpv6-client"] = new[] { ("546", "udp") },
            ["mdns"] = new[] { ("5353", "udp") },
            ["mysql"] = new[] { ("3306", "tcp") },
            ["postgresql"] = new[] { ("5432", "tcp") },
            ["samba"] = new[] { ("139", "tcp"), ("445", "tcp") },
            ["dns"] = new[] { ("53", "tcp"), ("53", "udp") },
            ["ntp"] = new[] { ("123", "udp") },
            ["redis"] = new[] { ("6379", "tcp") },
            ["smtp"] = new[] { ("25", "tcp") },
            ["ftp"] = new[] { ("21", "tcp") }
        };

        internal static NativeProbeResult ParseProbeOutput(string raw)
        {
            SplitProbeSections(raw, out string osPart, out string ufwPart, out string ufwAddedPart, out string fwdPart);

            string osPretty = "Linux", distroId = "linux", kernel = "", secMode = "Disabled";
            var osLines = SplitLines(osPart);
            if (osLines.Count >= 1)
            {
                var p = osLines[0].Split('|');
                osPretty = p[0].Trim();
                if (p.Length >= 2) distroId = p[1].Trim();
            }
            if (osLines.Count >= 2) kernel = osLines[1].Trim();
            if (osLines.Count >= 3) secMode = osLines[2].Trim();

            bool hasUfw = false, ufwActive = false;
            var ufwBody = new StringBuilder();
            foreach (string line in SplitLines(ufwPart))
            {
                if (line.StartsWith("HAS_UFW=", StringComparison.Ordinal)) { hasUfw = line == "HAS_UFW=1"; continue; }
                if (line.IndexOf("Status: active", StringComparison.OrdinalIgnoreCase) >= 0) ufwActive = true;
                ufwBody.AppendLine(line);
            }

            bool hasFwd = false, fwdActive = false, fwdEnabled = false;
            var fwdBody = new StringBuilder();
            foreach (string line in SplitLines(fwdPart))
            {
                if (line.StartsWith("HAS_FWD=", StringComparison.Ordinal)) { hasFwd = line == "HAS_FWD=1"; continue; }
                if (line.StartsWith("FWD_ACTIVE=", StringComparison.Ordinal)) { fwdActive = line == "FWD_ACTIVE=1"; continue; }
                if (string.Equals(line.Trim(), "enabled", StringComparison.OrdinalIgnoreCase)) { fwdEnabled = true; continue; }
                if (string.Equals(line.Trim(), "disabled", StringComparison.OrdinalIgnoreCase) || string.Equals(line.Trim(), "static", StringComparison.OrdinalIgnoreCase)) continue;
                fwdBody.AppendLine(line);
            }

            var cfg = new LinuxFwServerConfig
            {
                Mode = (ufwActive || fwdActive) ? "Normal" : "Disabled",
                AllowLocalSubnet = false
            };

            if (hasUfw)
            {
                var (uApps, uLans) = ParseUfwStatusToRules(ufwBody.ToString());
                if (uApps.Count == 0 && uLans.Count == 0)
                    (uApps, uLans) = ParseUfwShowAddedToRules(ufwAddedPart);
                MergeIntoConfig(cfg, uApps, uLans);
            }
            if (hasFwd)
            {
                var (fApps, fLans) = ParseFirewalldListAll(fwdBody.ToString());
                MergeIntoConfig(cfg, fApps, fLans);
            }
            DeduplicateConfigRules(cfg);

            var labels = new List<string>();
            if (hasUfw) labels.Add(ufwActive ? "ufw" : "ufw (inactive)");
            if (hasFwd) labels.Add(fwdActive ? "firewalld" : "firewalld (inactive)");

            var snap = new HostStatusSnapshot
            {
                DaemonVersion = "Native Only",
                OSPrettyName = osPretty,
                DistroID = distroId,
                SELinuxMode = secMode,
                KernelVersion = kernel,
                Mode = cfg.Mode,
                NfQueueActive = false,
                NativeFirewall = string.Join("+", labels),
                NativeTakenOver = false,
                UfwInstalled = hasUfw,
                FirewalldInstalled = hasFwd,
                AppExceptionsCount = cfg.AppExceptions.Count,
                LanRulesCount = cfg.LanRules.Count,
                SchedulesCount = 0,
                Config = cfg
            };

            return new NativeProbeResult
            {
                Snapshot = snap,
                UfwActive = ufwActive,
                FirewalldActive = fwdActive,
                FirewalldEnabled = fwdEnabled,
                RawUfwAdded = ufwAddedPart,
                RawFirewalldAll = fwdBody.ToString()
            };
        }

        internal static (List<AppException> Apps, List<LanIpRule> Lans) ParseUfwStatusToRules(string raw)
        {
            var apps = new List<AppException>();
            var lans = new List<LanIpRule>();
            var rules = new List<GranularRule>();

            foreach (string rawLine in SplitLines(raw))
            {
                string t = rawLine.Trim();
                var m = UfwStatusRx.Match(t);
                if (!m.Success) continue;

                string toPart = m.Groups[1].Value.Replace("(v6)", "").Trim();
                string actWord = m.Groups[2].Value.ToUpperInvariant();
                string dirWord = m.Groups[3].Value.ToUpperInvariant();
                string fromPart = m.Groups[4].Value.Replace("(v6)", "").Trim();
                string comment = m.Groups[5].Value.Trim();

                if (fromPart.EndsWith("(out)", StringComparison.OrdinalIgnoreCase))
                {
                    dirWord = "OUT";
                    fromPart = fromPart.Substring(0, fromPart.Length - 5).Trim();
                }

                string iface = "";
                toPart = ExtractIface(toPart, ref iface);
                fromPart = ExtractIface(fromPart, ref iface);

                SplitUfwToken(toPart, out string toAddr, out string toPort, out string toProto);
                SplitUfwToken(fromPart, out string fromAddr, out string fromPort, out string fromProto);
                string proto = toProto != "any" ? toProto : fromProto;

                string act = (actWord == "DENY" || actWord == "REJECT") ? "Block" : "Allow";
                string rateLimit = actWord == "LIMIT" ? "6/30s" : "";
                string dir = dirWord == "OUT" ? "Out" : "In";

                string remoteAddr = fromAddr;
                if (dir == "Out" && !string.Equals(toAddr, "Anywhere", StringComparison.OrdinalIgnoreCase) && toAddr.Length > 0)
                    remoteAddr = toAddr;
                if (string.Equals(remoteAddr, "Anywhere", StringComparison.OrdinalIgnoreCase))
                    remoteAddr = "";

                string portSpec = !string.IsNullOrEmpty(toPort) ? toPort : fromPort;
                if (string.IsNullOrEmpty(portSpec) && string.IsNullOrEmpty(remoteAddr) && !string.IsNullOrEmpty(toAddr) && !string.Equals(toAddr, "Anywhere", StringComparison.OrdinalIgnoreCase) && !LooksLikeIpOrCidr(toAddr))
                {
                    portSpec = toAddr;
                }
                if (string.IsNullOrEmpty(portSpec) && !string.IsNullOrEmpty(remoteAddr))
                {
                    lans.Add(new LanIpRule
                    {
                        Id = StableId("ufw-lan", t),
                        Enabled = true,
                        Address = remoteAddr,
                        Protocol = proto,
                        InboundAction = dir == "In" ? act : "Default",
                        OutboundAction = dir == "Out" ? act : "Default",
                        Note = string.IsNullOrEmpty(comment) ? "[UFW]" : $"[UFW] {comment}",
                        NativeBackend = "ufw"
                    });
                    continue;
                }

                rules.Add(new GranularRule
                {
                    Id = StableId("ufw-gr", t),
                    Name = string.IsNullOrEmpty(comment) ? "[UFW]" : $"[UFW] {comment}",
                    Action = act,
                    Direction = dir,
                    Protocol = proto,
                    RemoteAddresses = string.IsNullOrEmpty(remoteAddr) ? null : remoteAddr,
                    InterfaceName = string.IsNullOrEmpty(iface) ? null : iface,
                    RateLimit = string.IsNullOrEmpty(rateLimit) ? null : rateLimit,
                    LocalPorts = dir == "In" ? portSpec : null,
                    RemotePorts = dir == "Out" ? portSpec : null,
                    NativeBackend = "ufw"
                });
            }

            if (rules.Count > 0)
            {
                apps.Add(new AppException
                {
                    Id = "ufw-imported-global",
                    SubjectKind = "Global",
                    Target = "*",
                    PolicyKind = "RuleList",
                    Rules = rules,
                    Comment = "UFW Rules"
                });
            }
            return (apps, lans);
        }

        internal static (List<AppException> Apps, List<LanIpRule> Lans) ParseUfwShowAddedToRules(string raw)
        {
            var rules = new List<GranularRule>();
            var lans = new List<LanIpRule>();
            foreach (string line in SplitLines(raw))
            {
                if (TryParseUfwShowAddedLine(line.Trim(), out bool isLan, out var gr, out var lr, out _))
                {
                    if (isLan) lans.Add(lr);
                    else rules.Add(gr);
                }
            }
            var apps = new List<AppException>();
            if (rules.Count > 0)
            {
                apps.Add(new AppException
                {
                    Id = "ufw-imported-global",
                    SubjectKind = "Global",
                    Target = "*",
                    PolicyKind = "RuleList",
                    Rules = rules,
                    Comment = "UFW Rules"
                });
            }
            return (apps, lans);
        }

        internal static bool TryParseUfwShowAddedLine(string t, out bool isLan, out GranularRule gr, out LanIpRule lr, out string rawArgs)
        {
            isLan = false;
            gr = new GranularRule();
            lr = new LanIpRule();
            rawArgs = "";
            if (!t.StartsWith("ufw ", StringComparison.Ordinal)) return false;

            rawArgs = t.Substring(4).Trim();
            var fields = SplitShellTokens(rawArgs);
            if (fields.Count < 2) return false;

            string actWord = fields[0].ToLowerInvariant();
            string act = (actWord == "deny" || actWord == "reject") ? "Block" : "Allow";
            string rateLimit = actWord == "limit" ? "6/30s" : "";
            string dir = "In";
            string portSpec = "", proto = "any", remoteAddr = "", iface = "", comment = "";

            for (int i = 1; i < fields.Count; i++)
            {
                if (string.Equals(fields[i], "comment", StringComparison.OrdinalIgnoreCase))
                {
                    if (i + 1 < fields.Count)
                        comment = string.Join(" ", fields.Skip(i + 1)).Trim('\'', '"');
                    break;
                }
                switch (fields[i])
                {
                    case "out": dir = "Out"; break;
                    case "in": dir = "In"; break;
                    case "log":
                    case "log-all":
                        break;
                    case "on":
                        if (i + 1 < fields.Count) iface = fields[++i];
                        break;
                    case "from":
                        if (i + 1 < fields.Count)
                        {
                            string v = fields[++i];
                            if (!IsAnyUfwAddress(v) && dir == "In") remoteAddr = v;
                        }
                        break;
                    case "to":
                        if (i + 1 < fields.Count)
                        {
                            string v = fields[++i];
                            if (!IsAnyUfwAddress(v) && dir == "Out") remoteAddr = v;
                        }
                        break;
                    case "port":
                        if (i + 1 < fields.Count) portSpec = fields[++i].Replace(':', '-');
                        break;
                    case "proto":
                        if (i + 1 < fields.Count) proto = fields[++i];
                        break;
                    default:
                        if (string.IsNullOrEmpty(portSpec))
                        {
                            if (fields[i].Contains("/tcp") || fields[i].Contains("/udp") || IsNumericOrRangePort(fields[i]))
                                SplitUfwToken(fields[i], out _, out portSpec, out proto);
                            else if (!LooksLikeIpOrCidr(fields[i]))
                                portSpec = fields[i];
                        }
                        break;
                }
            }

            if (string.IsNullOrEmpty(portSpec) && !string.IsNullOrEmpty(remoteAddr))
            {
                isLan = true;
                lr = new LanIpRule
                {
                    Id = StableId("ufw-add-lan", t),
                    Enabled = true,
                    Address = remoteAddr,
                    Protocol = proto,
                    InboundAction = dir == "In" ? act : "Default",
                    OutboundAction = dir == "Out" ? act : "Default",
                    Note = string.IsNullOrEmpty(comment) ? "[UFW]" : $"[UFW] {comment}",
                    NativeBackend = "ufw"
                };
                return true;
            }

            gr = new GranularRule
            {
                Id = StableId("ufw-add-gr", t),
                Name = string.IsNullOrEmpty(comment) ? "[UFW]" : $"[UFW] {comment}",
                Action = act,
                Direction = dir,
                Protocol = proto,
                RemoteAddresses = string.IsNullOrEmpty(remoteAddr) ? null : remoteAddr,
                InterfaceName = string.IsNullOrEmpty(iface) ? null : iface,
                RateLimit = string.IsNullOrEmpty(rateLimit) ? null : rateLimit,
                LocalPorts = dir == "In" ? portSpec : null,
                RemotePorts = dir == "Out" ? portSpec : null,
                NativeBackend = "ufw"
            };
            return true;
        }

        internal static (List<AppException> Apps, List<LanIpRule> Lans) ParseFirewalldListAll(string raw)
        {
            var rules = new List<GranularRule>();
            var lans = new List<LanIpRule>();
            bool inRich = false;

            foreach (string rawLine in SplitLines(raw))
            {
                string t = rawLine.Trim();
                if (t.Length == 0) continue;
                if (t.StartsWith("rich rules:", StringComparison.Ordinal)) { inRich = true; continue; }

                if (!inRich && t.StartsWith("services:", StringComparison.Ordinal))
                {
                    string rest = t.Substring("services:".Length).Trim();
                    foreach (string svc in rest.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (BuiltinFwdServices.TryGetValue(svc, out var pairs))
                        {
                            foreach (var (port, proto) in pairs)
                            {
                                rules.Add(new GranularRule
                                {
                                    Id = StableId("fwd-svc", $"{svc}|{port}|{proto}"),
                                    Name = $"[firewalld] service: {svc}",
                                    Action = "Allow",
                                    Direction = "In",
                                    Protocol = proto,
                                    LocalPorts = port,
                                    NativeBackend = "firewalld"
                                });
                            }
                        }
                        else
                        {
                            rules.Add(new GranularRule
                            {
                                Id = StableId("fwd-svc", svc),
                                Name = $"[firewalld] service: {svc}",
                                Action = "Allow",
                                Direction = "In",
                                Protocol = "any",
                                LocalPorts = svc,
                                NativeBackend = "firewalld"
                            });
                        }
                    }
                    continue;
                }

                if (!inRich && t.StartsWith("ports:", StringComparison.Ordinal))
                {
                    string rest = t.Substring("ports:".Length).Trim();
                    foreach (string tok in rest.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        SplitUfwToken(tok, out _, out string port, out string proto);
                        if (!string.IsNullOrEmpty(port))
                        {
                            rules.Add(new GranularRule
                            {
                                Id = StableId("fwd-port", tok),
                                Name = $"[firewalld] port {tok}",
                                Action = "Allow",
                                Direction = "In",
                                Protocol = proto,
                                LocalPorts = port,
                                NativeBackend = "firewalld"
                            });
                        }
                    }
                    continue;
                }

                if (!inRich && t.StartsWith("sources:", StringComparison.Ordinal))
                {
                    string rest = t.Substring("sources:".Length).Trim();
                    foreach (string src in rest.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        lans.Add(new LanIpRule
                        {
                            Id = StableId("fwd-src", src),
                            Enabled = true,
                            Address = src,
                            Protocol = "any",
                            InboundAction = "Allow",
                            OutboundAction = "Default",
                            Note = "[firewalld source]",
                            NativeBackend = "firewalld"
                        });
                    }
                    continue;
                }

                if (inRich && t.StartsWith("rule ", StringComparison.Ordinal))
                {
                    string act = (t.Contains(" reject") || t.Contains(" drop")) ? "Block" : "Allow";
                    string src = "";
                    var sm = RichSrcRx.Match(t);
                    if (sm.Success) src = sm.Groups[1].Value;
                    string port = "", proto = "any";
                    var pm = RichPortRx.Match(t);
                    if (pm.Success) { port = pm.Groups[1].Value; proto = pm.Groups[2].Value; }

                    if (string.IsNullOrEmpty(port) && !string.IsNullOrEmpty(src))
                    {
                        lans.Add(new LanIpRule
                        {
                            Id = StableId("fwd-rich-lan", t),
                            Enabled = true,
                            Address = src,
                            Protocol = "any",
                            InboundAction = act,
                            OutboundAction = "Default",
                            Note = "[firewalld rich]",
                            NativeBackend = "firewalld"
                        });
                    }
                    else
                    {
                        rules.Add(new GranularRule
                        {
                            Id = StableId("fwd-rich-gr", t),
                            Name = "[firewalld rich]",
                            Action = act,
                            Direction = "In",
                            Protocol = proto,
                            RemoteAddresses = string.IsNullOrEmpty(src) ? null : src,
                            LocalPorts = port,
                            NativeBackend = "firewalld"
                        });
                    }
                }
                else if (t.Contains(":"))
                {
                    inRich = false;
                }
            }

            var apps = new List<AppException>();
            if (rules.Count > 0)
            {
                apps.Add(new AppException
                {
                    Id = "firewalld-imported-global",
                    SubjectKind = "Global",
                    Target = "*",
                    PolicyKind = "RuleList",
                    Rules = rules,
                    Comment = "firewalld Rules"
                });
            }
            return (apps, lans);
        }

        internal static List<string> BuildDiffCommands(
            LinuxFwServerConfig prevCfg,
            LinuxFwServerConfig newCfg,
            bool hasUfw,
            bool hasFwd,
            bool fwdActive,
            string rawUfwAdded,
            string rawFwdAll,
            string defaultBackend)
        {
            var cmds = new List<string>();
            bool fwdChanged = false;

            if (hasUfw)
            {
                var oldGr = CollectGranularForBackend(prevCfg, "ufw", defaultBackend);
                var newGr = CollectGranularForBackend(newCfg, "ufw", defaultBackend);

                foreach (var oldItem in oldGr)
                {
                    if (MatchesGranularSet(oldItem, newGr)) continue;
                    AppendUfwDeleteGranularCommands(cmds, oldItem, rawUfwAdded);
                }
                foreach (var newItem in newGr)
                {
                    if (MatchesGranularSet(newItem, oldGr)) continue;
                    AppendUfwAddGranularCommands(cmds, newItem);
                }

                var oldLan = CollectLanForBackend(prevCfg, "ufw", defaultBackend);
                var newLan = CollectLanForBackend(newCfg, "ufw", defaultBackend);

                foreach (var oldLr in oldLan)
                {
                    if (MatchesLanSet(oldLr, newLan)) continue;
                    AppendUfwDeleteLanCommands(cmds, oldLr, rawUfwAdded);
                }
                foreach (var newLr in newLan)
                {
                    if (MatchesLanSet(newLr, oldLan)) continue;
                    foreach (var g in LanToGranulars(newLr))
                        AppendUfwAddGranularCommands(cmds, g);
                }
            }

            if (hasFwd)
            {
                var oldGr = CollectGranularForBackend(prevCfg, "firewalld", defaultBackend);
                var newGr = CollectGranularForBackend(newCfg, "firewalld", defaultBackend);

                foreach (var oldItem in oldGr)
                {
                    if (MatchesGranularSet(oldItem, newGr)) continue;
                    if (AppendFwdDeleteGranularCommands(cmds, oldItem, rawFwdAll, fwdActive)) fwdChanged = true;
                }
                foreach (var newItem in newGr)
                {
                    if (MatchesGranularSet(newItem, oldGr)) continue;
                    AppendFwdAddGranularCommands(cmds, newItem, fwdActive);
                    fwdChanged = true;
                }

                var oldLan = CollectLanForBackend(prevCfg, "firewalld", defaultBackend);
                var newLan = CollectLanForBackend(newCfg, "firewalld", defaultBackend);

                foreach (var oldLr in oldLan)
                {
                    if (MatchesLanSet(oldLr, newLan)) continue;
                    if (AppendFwdDeleteLanCommands(cmds, oldLr, rawFwdAll, fwdActive)) fwdChanged = true;
                }
                foreach (var newLr in newLan)
                {
                    if (MatchesLanSet(newLr, oldLan)) continue;
                    AppendFwdAddLanCommands(cmds, newLr, fwdActive);
                    fwdChanged = true;
                }
            }

            if (fwdChanged && fwdActive)
                cmds.Add("firewall-cmd --reload");

            // Avoid failing a chained delete when multiple parsed UI entries resolve to the same native delete command.
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var deduped = new List<string>(cmds.Count);
            foreach (string c in cmds)
                if (seen.Add(c)) deduped.Add(c);
            return deduped;
        }

        private static void AppendUfwAddGranularCommands(List<string> cmds, GranularRule gr)
        {
            foreach (string dir in ExpandUfwDirections(gr.Direction))
            {
                string rawPorts = dir == "Out" && !string.IsNullOrWhiteSpace(gr.RemotePorts)
                    ? gr.RemotePorts!
                    : (!string.IsNullOrWhiteSpace(gr.LocalPorts) ? gr.LocalPorts! : (gr.RemotePorts ?? ""));
                rawPorts = rawPorts.Trim();
                if (rawPorts == "*") rawPorts = "";

                var portTokens = string.IsNullOrEmpty(rawPorts)
                    ? new[] { "" }
                    : rawPorts.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries).Select(p => p.Trim()).Where(p => p.Length > 0).ToArray();

                foreach (string addr in ExpandNativeAddresses(gr.RemoteAddresses))
                {
                    foreach (string pt in portTokens)
                    {
                        foreach (string pr in ExpandProtos(gr.Protocol, pt))
                        {
                            var args = BuildUfwArgsForTuple(gr.Action, gr.RateLimit, dir, gr.InterfaceName, addr, pt, pr);
                            cmds.Add("ufw " + string.Join(" ", args.Select(EscapeShArg)));
                        }
                    }
                }
            }
        }

        private static void AppendUfwDeleteGranularCommands(List<string> cmds, GranularRule gr, string rawUfwAdded)
        {
            int matched = 0;
            foreach (string line in SplitLines(rawUfwAdded))
            {
                if (!TryParseUfwShowAddedLine(line.Trim(), out bool isLan, out var parsedGr, out _, out string rawArgs) || isLan) continue;
                if (UfwGranularMatches(gr, parsedGr))
                {
                    matched++;
                    cmds.Add($"ufw --force delete {EscapeRawShellArgs(rawArgs)}");
                }
            }
            if (matched > 0) return;

            foreach (string dir in ExpandUfwDirections(gr.Direction))
            {
                string rawPorts = dir == "Out" && !string.IsNullOrWhiteSpace(gr.RemotePorts)
                    ? gr.RemotePorts!
                    : (!string.IsNullOrWhiteSpace(gr.LocalPorts) ? gr.LocalPorts! : (gr.RemotePorts ?? ""));
                rawPorts = rawPorts.Trim();
                if (rawPorts == "*") rawPorts = "";
                var portTokens = string.IsNullOrEmpty(rawPorts)
                    ? new[] { "" }
                    : rawPorts.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries).Select(p => p.Trim()).Where(p => p.Length > 0).ToArray();

                foreach (string addr in ExpandNativeAddresses(gr.RemoteAddresses))
                {
                    foreach (string pt in portTokens)
                    {
                        foreach (string pr in ExpandProtos(gr.Protocol, pt))
                        {
                            var args = BuildUfwArgsForTuple(gr.Action, gr.RateLimit, dir, gr.InterfaceName, addr, pt, pr);
                            cmds.Add("ufw --force delete " + string.Join(" ", args.Select(EscapeShArg)));
                        }
                    }
                }
            }
        }

        private static void AppendUfwDeleteLanCommands(List<string> cmds, LanIpRule lr, string rawUfwAdded)
        {
            string kTarget = LanSemanticKey(lr);
            int matched = 0;
            foreach (string line in SplitLines(rawUfwAdded))
            {
                if (!TryParseUfwShowAddedLine(line.Trim(), out bool isLan, out var parsedGr, out var parsedLr, out string rawArgs)) continue;
                if (isLan && LanSemanticKey(parsedLr) == kTarget)
                {
                    matched++;
                    cmds.Add($"ufw --force delete {EscapeRawShellArgs(rawArgs)}");
                    continue;
                }
                if (!isLan)
                {
                    foreach (var g in LanToGranulars(lr))
                    {
                        if (UfwGranularMatches(g, parsedGr))
                        {
                            matched++;
                            cmds.Add($"ufw --force delete {EscapeRawShellArgs(rawArgs)}");
                            break;
                        }
                    }
                }
            }
            if (matched > 0) return;

            foreach (var g in LanToGranulars(lr))
                AppendUfwDeleteGranularCommands(cmds, g, string.Empty);
        }

        private static string FwdCmd(bool active, string flag) => active ? $"firewall-cmd --permanent {EscapeShArg(flag)}" : $"firewall-offline-cmd {EscapeShArg(flag)}";

        private static void AppendFwdAddGranularCommands(List<string> cmds, GranularRule gr, bool active)
        {
            string ports = !string.IsNullOrWhiteSpace(gr.LocalPorts) && gr.LocalPorts != "*"
                ? gr.LocalPorts!.Trim()
                : (gr.RemotePorts ?? "").Trim();
            if (ports == "*") ports = "";
            ports = ports.Replace(':', '-');
            var addrs = ExpandNativeAddresses(gr.RemoteAddresses);

            bool canSimplePort = string.Equals(gr.Action, "Allow", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(gr.Direction, "Out", StringComparison.OrdinalIgnoreCase)
                && addrs.Count == 1 && addrs[0] == "any"
                && !string.IsNullOrEmpty(ports)
                && !string.Equals(gr.Protocol, "any", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(gr.Protocol);

            if (canSimplePort)
            {
                foreach (string tok in ports.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    string pt = tok.Trim();
                    if (pt.Length == 0) continue;
                    foreach (string pr in ExpandProtos(gr.Protocol, pt))
                        cmds.Add(FwdCmd(active, $"--add-port={pt}/{pr}"));
                }
                return;
            }

            string actWord = string.Equals(gr.Action, "Block", StringComparison.OrdinalIgnoreCase) ? "drop" : "accept";
            var portTokens = string.IsNullOrEmpty(ports) ? new[] { "" } : ports.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string a in addrs)
            {
                var families = a == "any" ? new[] { "ipv4", "ipv6" } : new[] { a.Contains(":") ? "ipv6" : "ipv4" };
                foreach (string fam in families)
                {
                    foreach (string ptRaw in portTokens)
                    {
                        string pt = ptRaw.Trim();
                        var protos = string.IsNullOrEmpty(pt) ? new[] { "" } : ExpandProtos(gr.Protocol, pt);
                        foreach (string pr in protos)
                        {
                            var parts = new List<string> { $"rule family=\"{fam}\"" };
                            if (a != "any") parts.Add($"source address=\"{a}\"");
                            if (!string.IsNullOrEmpty(pt) && (pr == "tcp" || pr == "udp"))
                                parts.Add($"port port=\"{pt}\" protocol=\"{pr}\"");
                            parts.Add(actWord);
                            cmds.Add(FwdCmd(active, "--add-rich-rule=" + string.Join(" ", parts)));
                        }
                    }
                }
            }
        }

        private static bool AppendFwdDeleteGranularCommands(List<string> cmds, GranularRule gr, string rawFwdAll, bool active)
        {
            bool changed = false;
            string name = gr.Name ?? "";
            if (name.StartsWith("[firewalld] service:", StringComparison.OrdinalIgnoreCase))
            {
                string svc = name.Substring("[firewalld] service:".Length).Trim();
                if (!string.IsNullOrEmpty(svc))
                {
                    cmds.Add(FwdCmd(active, $"--remove-service={svc}"));
                    return true;
                }
            }

            bool inRich = false;
            foreach (string rawLine in SplitLines(rawFwdAll))
            {
                string t = rawLine.Trim();
                if (t.Length == 0) continue;
                if (t.StartsWith("rich rules:", StringComparison.Ordinal)) { inRich = true; continue; }
                if (!inRich && t.StartsWith("ports:", StringComparison.Ordinal))
                {
                    foreach (string tok in t.Substring("ports:".Length).Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        SplitUfwToken(tok, out _, out string p, out string pr);
                        var cand = new GranularRule { Action = "Allow", Direction = "In", Protocol = pr, LocalPorts = p };
                        if (UfwGranularMatches(gr, cand))
                        {
                            cmds.Add(FwdCmd(active, $"--remove-port={tok}"));
                            changed = true;
                        }
                    }
                    continue;
                }
                if (inRich && t.StartsWith("rule ", StringComparison.Ordinal))
                {
                    string act = (t.Contains(" reject") || t.Contains(" drop")) ? "Block" : "Allow";
                    string src = "";
                    var sm = RichSrcRx.Match(t);
                    if (sm.Success) src = sm.Groups[1].Value;
                    string port = "", proto = "any";
                    var pm = RichPortRx.Match(t);
                    if (pm.Success) { port = pm.Groups[1].Value; proto = pm.Groups[2].Value; }
                    var cand = new GranularRule { Action = act, Direction = "In", Protocol = proto, RemoteAddresses = src, LocalPorts = port };
                    if (UfwGranularMatches(gr, cand))
                    {
                        cmds.Add(FwdCmd(active, $"--remove-rich-rule={t}"));
                        changed = true;
                    }
                }
                else if (t.Contains(":")) inRich = false;
            }
            return changed;
        }

        private static void AppendFwdAddLanCommands(List<string> cmds, LanIpRule lr, bool active)
        {
            foreach (string a in ExpandNativeAddresses(lr.Address))
            {
                if (a == "any") continue;
                string inPorts = (lr.InboundPorts ?? "").Trim();
                if (string.Equals(lr.InboundAction, "Allow", StringComparison.OrdinalIgnoreCase)
                    && string.IsNullOrEmpty(inPorts)
                    && (string.IsNullOrWhiteSpace(lr.Protocol) || string.Equals(lr.Protocol, "any", StringComparison.OrdinalIgnoreCase)))
                {
                    cmds.Add(FwdCmd(active, $"--add-source={a}"));
                    continue;
                }
                if (string.Equals(lr.InboundAction, "Allow", StringComparison.OrdinalIgnoreCase) || string.Equals(lr.InboundAction, "Block", StringComparison.OrdinalIgnoreCase))
                {
                    AppendFwdAddGranularCommands(cmds, new GranularRule
                    {
                        Action = string.Equals(lr.InboundAction, "Block", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow",
                        Direction = "In",
                        Protocol = lr.Protocol,
                        RemoteAddresses = a,
                        LocalPorts = inPorts
                    }, active);
                }
            }
        }

        private static bool AppendFwdDeleteLanCommands(List<string> cmds, LanIpRule lr, string rawFwdAll, bool active)
        {
            bool changed = false;
            bool inRich = false;
            var addrs = ExpandNativeAddresses(lr.Address);

            foreach (string rawLine in SplitLines(rawFwdAll))
            {
                string t = rawLine.Trim();
                if (t.Length == 0) continue;
                if (t.StartsWith("rich rules:", StringComparison.Ordinal)) { inRich = true; continue; }
                if (!inRich && t.StartsWith("sources:", StringComparison.Ordinal))
                {
                    foreach (string src in t.Substring("sources:".Length).Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (addrs.Any(a => string.Equals(a, src, StringComparison.OrdinalIgnoreCase)) && string.Equals(lr.InboundAction, "Allow", StringComparison.OrdinalIgnoreCase))
                        {
                            cmds.Add(FwdCmd(active, $"--remove-source={src}"));
                            changed = true;
                        }
                    }
                    continue;
                }
                if (inRich && t.StartsWith("rule ", StringComparison.Ordinal))
                {
                    string act = (t.Contains(" reject") || t.Contains(" drop")) ? "Block" : "Allow";
                    string src = "";
                    var sm = RichSrcRx.Match(t);
                    if (sm.Success) src = sm.Groups[1].Value;
                    var pm = RichPortRx.Match(t);
                    string port = pm.Success ? pm.Groups[1].Value : "";
                    if (string.IsNullOrEmpty(port) && !string.IsNullOrEmpty(src) && addrs.Any(a => string.Equals(a, src, StringComparison.OrdinalIgnoreCase)))
                    {
                        string expected = act == "Block" ? "Block" : "Allow";
                        if (string.Equals(lr.InboundAction, expected, StringComparison.OrdinalIgnoreCase))
                        {
                            cmds.Add(FwdCmd(active, $"--remove-rich-rule={t}"));
                            changed = true;
                        }
                    }
                }
                else if (t.Contains(":")) inRich = false;
            }
            if (!changed && !string.IsNullOrWhiteSpace(lr.InboundPorts))
            {
                foreach (var g in LanToGranulars(lr))
                    if (AppendFwdDeleteGranularCommands(cmds, g, rawFwdAll, active)) changed = true;
            }
            return changed;
        }

        private static List<GranularRule> CollectGranularForBackend(LinuxFwServerConfig cfg, string backend, string defaultBackend)
        {
            var list = new List<GranularRule>();
            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.Disabled || !string.Equals(ex.SubjectKind, "Global", StringComparison.OrdinalIgnoreCase) || ex.PolicyKind != "RuleList" || ex.Rules == null)
                    continue;
                foreach (var gr in ex.Rules)
                {
                    if (gr.Disabled) continue;
                    string nb = PortRuleHelper.ResolveGranularNativeBackend(ex, gr);
                    if (string.IsNullOrEmpty(nb)) nb = defaultBackend;
                    if (HasBackend(nb, backend)) list.Add(gr);
                }
            }
            return list;
        }

        private static List<LanIpRule> CollectLanForBackend(LinuxFwServerConfig cfg, string backend, string defaultBackend)
        {
            var list = new List<LanIpRule>();
            foreach (var lr in cfg.LanRules)
            {
                if (!lr.Enabled) continue;
                string nb = PortRuleHelper.ResolveLanNativeBackend(lr);
                if (string.IsNullOrEmpty(nb)) nb = defaultBackend;
                if (HasBackend(nb, backend)) list.Add(lr);
            }
            return list;
        }

        private static bool HasBackend(string backendSpec, string name)
        {
            if (string.IsNullOrWhiteSpace(backendSpec)) return false;
            foreach (string p in backendSpec.ToLowerInvariant().Split(new[] { '+', ',', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                if (p == name) return true;
            return false;
        }

        private static List<GranularRule> LanToGranulars(LanIpRule lr)
        {
            var list = new List<GranularRule>();
            if (string.Equals(lr.InboundAction, "Allow", StringComparison.OrdinalIgnoreCase) || string.Equals(lr.InboundAction, "Block", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(new GranularRule
                {
                    Action = string.Equals(lr.InboundAction, "Block", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow",
                    Direction = "In",
                    Protocol = lr.Protocol,
                    RemoteAddresses = lr.Address,
                    LocalPorts = lr.InboundPorts
                });
            }
            if (string.Equals(lr.OutboundAction, "Allow", StringComparison.OrdinalIgnoreCase) || string.Equals(lr.OutboundAction, "Block", StringComparison.OrdinalIgnoreCase))
            {
                list.Add(new GranularRule
                {
                    Action = string.Equals(lr.OutboundAction, "Block", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow",
                    Direction = "Out",
                    Protocol = lr.Protocol,
                    RemoteAddresses = lr.Address,
                    RemotePorts = lr.OutboundPorts
                });
            }
            return list;
        }

        private static List<string> ExpandNativeAddresses(string? addrSpec)
        {
            string t = (addrSpec ?? "").Trim();
            if (t.Length == 0 || t == "*" || string.Equals(t, "any", StringComparison.OrdinalIgnoreCase) || string.Equals(t, "Anywhere", StringComparison.OrdinalIgnoreCase))
                return new List<string> { "any" };
            var res = new List<string>();
            foreach (string raw in t.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string p = raw.Trim();
                if (p.Length == 0) continue;
                if (string.Equals(p, "LocalSubnet", StringComparison.OrdinalIgnoreCase) || string.Equals(p, "LAN", StringComparison.OrdinalIgnoreCase))
                {
                    res.Add("10.0.0.0/8"); res.Add("172.16.0.0/12"); res.Add("192.168.0.0/16");
                }
                else res.Add(p);
            }
            if (res.Count == 0) res.Add("any");
            return res;
        }

        private static IEnumerable<string> ExpandUfwDirections(string? dir)
        {
            if (string.Equals(dir, "InOut", StringComparison.OrdinalIgnoreCase)) return new[] { "In", "Out" };
            if (string.Equals(dir, "Out", StringComparison.OrdinalIgnoreCase)) return new[] { "Out" };
            return new[] { "In" };
        }

        private static IEnumerable<string> ExpandProtos(string? proto, string portSpec)
        {
            string p = (proto ?? "").Trim().ToLowerInvariant();
            if (p == "tcp" || p == "udp") return new[] { p };
            if (p == "tcpudp" || (!string.IsNullOrEmpty(portSpec) && (p == "" || p == "*" || p == "any")))
                return new[] { "tcp", "udp" };
            return new[] { "any" };
        }

        private static List<string> BuildUfwArgsForTuple(string act, string? rateLimit, string dir, string? iface, string remoteAddr, string portSpec, string proto)
        {
            string actWord = string.Equals(act, "Block", StringComparison.OrdinalIgnoreCase) ? "deny" : (!string.IsNullOrWhiteSpace(rateLimit) ? "limit" : "allow");
            var args = new List<string> { actWord, string.Equals(dir, "Out", StringComparison.OrdinalIgnoreCase) ? "out" : "in" };
            string cleanIf = (iface ?? "").Trim();
            if (!string.IsNullOrEmpty(cleanIf)) { args.Add("on"); args.Add(cleanIf); }

            if (!string.Equals(dir, "Out", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrEmpty(remoteAddr) && remoteAddr != "any") { args.Add("from"); args.Add(remoteAddr); args.Add("to"); args.Add("any"); }
                else if (!string.IsNullOrEmpty(portSpec) || !string.IsNullOrEmpty(cleanIf)) { args.Add("from"); args.Add("any"); args.Add("to"); args.Add("any"); }
            }
            else
            {
                args.Add("to");
                args.Add(!string.IsNullOrEmpty(remoteAddr) && remoteAddr != "any" ? remoteAddr : "any");
            }

            string ufwPort = (portSpec ?? "").Trim().Replace('-', ':');
            if (!string.IsNullOrEmpty(ufwPort) && ufwPort != "*")
            {
                args.Add("port");
                args.Add(ufwPort);
            }
            if (proto == "tcp" || proto == "udp")
            {
                args.Add("proto");
                args.Add(proto);
            }
            return args;
        }

        private static bool UfwGranularMatches(GranularRule target, GranularRule candidate)
        {
            if (!string.Equals(target.Action, candidate.Action, StringComparison.OrdinalIgnoreCase)) return false;
            if (!string.Equals(target.Direction, "InOut", StringComparison.OrdinalIgnoreCase) && !string.Equals(target.Direction, candidate.Direction, StringComparison.OrdinalIgnoreCase)) return false;

            string tp = (target.Protocol ?? "").Trim().ToLowerInvariant();
            string cp = (candidate.Protocol ?? "").Trim().ToLowerInvariant();
            if (tp == "" || tp == "*") tp = "any";
            if (cp == "" || cp == "*") cp = "any";
            if (tp != "any" && cp != "any" && tp != cp)
            {
                if (tp != "tcpudp" || (cp != "tcp" && cp != "udp")) return false;
            }

            string tAddr = (target.RemoteAddresses ?? "").Trim();
            string cAddr = (candidate.RemoteAddresses ?? "").Trim();
            if (!string.Equals(tAddr, cAddr, StringComparison.OrdinalIgnoreCase))
            {
                var exp = ExpandNativeAddresses(tAddr);
                if (!exp.Any(e => string.Equals(e, cAddr, StringComparison.OrdinalIgnoreCase) || (e == "any" && cAddr == "")))
                    return false;
            }
            if (!string.Equals((target.InterfaceName ?? "").Trim(), (candidate.InterfaceName ?? "").Trim(), StringComparison.OrdinalIgnoreCase))
                return false;

            string norm(string? s) => (s ?? "").Trim().Replace(':', '-');
            string tPort = norm(target.LocalPorts);
            if (string.Equals(candidate.Direction, "Out", StringComparison.OrdinalIgnoreCase) && norm(target.RemotePorts) != "")
                tPort = norm(target.RemotePorts);
            string cPort = norm(candidate.LocalPorts);
            if (string.Equals(candidate.Direction, "Out", StringComparison.OrdinalIgnoreCase) && norm(candidate.RemotePorts) != "")
                cPort = norm(candidate.RemotePorts);
            return string.Equals(tPort, cPort, StringComparison.OrdinalIgnoreCase);
        }

        private static bool MatchesGranularSet(GranularRule target, List<GranularRule> list)
        {
            string k = GranularSemanticKey(target);
            return list.Any(it => GranularSemanticKey(it) == k);
        }

        private static bool MatchesLanSet(LanIpRule target, List<LanIpRule> list)
        {
            string k = LanSemanticKey(target);
            return list.Any(it => LanSemanticKey(it) == k);
        }

        private static string GranularSemanticKey(GranularRule gr)
        {
            string p = (gr.Protocol ?? "").Trim().ToLowerInvariant();
            if (p == "" || p == "*") p = "any";
            string lp = (gr.LocalPorts ?? "").Trim().Replace(':', '-');
            string rp = (gr.RemotePorts ?? "").Trim().Replace(':', '-');
            return $"{gr.Action}|{gr.Direction}|{p}|{(gr.RemoteAddresses ?? "").Trim()}|{lp}|{rp}|{(gr.InterfaceName ?? "").Trim()}|{(gr.RateLimit ?? "").Trim()}".ToLowerInvariant();
        }

        private static string LanSemanticKey(LanIpRule lr)
        {
            string p = (lr.Protocol ?? "").Trim().ToLowerInvariant();
            if (p == "" || p == "*") p = "any";
            return $"{(lr.Address ?? "").Trim()}|{p}|{lr.InboundAction}|{(lr.InboundPorts ?? "").Trim()}|{lr.OutboundAction}|{(lr.OutboundPorts ?? "").Trim()}".ToLowerInvariant();
        }

        private static void MergeIntoConfig(LinuxFwServerConfig cfg, List<AppException> apps, List<LanIpRule> lans)
        {
            foreach (var app in apps)
            {
                var ex = cfg.AppExceptions.FirstOrDefault(x => string.Equals(x.Id, app.Id, StringComparison.OrdinalIgnoreCase));
                if (ex == null) cfg.AppExceptions.Add(app);
                else if (app.Rules != null)
                {
                    ex.Rules ??= new List<GranularRule>();
                    ex.Rules.AddRange(app.Rules);
                }
            }
            cfg.LanRules.AddRange(lans);
        }

        private static void DeduplicateConfigRules(LinuxFwServerConfig cfg)
        {
            var seenGlobal = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.PolicyKind != "RuleList" || ex.Rules == null) continue;
                var kept = new List<GranularRule>();
                foreach (var r in ex.Rules)
                {
                    string k = GranularSemanticKey(r);
                    if (seenGlobal.Add(k)) kept.Add(r);
                }
                ex.Rules = kept;
            }
            var seenLan = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var keptLan = new List<LanIpRule>();
            foreach (var lr in cfg.LanRules)
            {
                if (seenLan.Add(LanSemanticKey(lr))) keptLan.Add(lr);
            }
            cfg.LanRules = keptLan;
        }

        private static string ExtractIface(string part, ref string iface)
        {
            int idx = part.IndexOf(" on ", StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                string after = part.Substring(idx + 4).Trim();
                var tok = after.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (tok.Length > 0 && string.IsNullOrEmpty(iface)) iface = tok[0];
                return part.Substring(0, idx).Trim();
            }
            if (part.StartsWith("on ", StringComparison.OrdinalIgnoreCase))
            {
                var tok = part.Substring(3).Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (tok.Length > 0 && string.IsNullOrEmpty(iface)) iface = tok[0];
                return "";
            }
            return part;
        }

        private static void SplitUfwToken(string tok, out string addr, out string port, out string proto)
        {
            addr = ""; port = ""; proto = "any";
            string s = (tok ?? "").Trim();
            if (s.Length == 0) return;
            int slash = s.IndexOf('/');
            if (slash > 0)
            {
                string tail = s.Substring(slash + 1).Trim().ToLowerInvariant();
                if (tail == "tcp" || tail == "udp")
                {
                    proto = tail;
                    s = s.Substring(0, slash).Trim();
                }
            }
            if (IsNumericOrRangePort(s)) port = s.Replace(':', '-');
            else addr = s;
        }

        private static bool IsNumericOrRangePort(string s)
        {
            if (string.IsNullOrWhiteSpace(s)) return false;
            string n = s.Trim().Replace(':', '-');
            if (n.Contains(".")) return false;
            foreach (string part in n.Split(','))
            {
                string p = part.Trim();
                if (p.Length == 0) return false;
                if (p.Contains("-"))
                {
                    var ab = p.Split('-');
                    if (ab.Length != 2 || !int.TryParse(ab[0], out _) || !int.TryParse(ab[1], out _)) return false;
                }
                else if (!int.TryParse(p, out _)) return false;
            }
            return true;
        }

        private static string StableId(string prefix, string seed)
        {
            using var sha = SHA1.Create();
            byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(seed ?? ""));
            var sb = new StringBuilder(prefix.Length + 1 + 12);
            sb.Append(prefix).Append('-');
            for (int i = 0; i < 6; i++) sb.Append(hash[i].ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        internal static string EscapeShArg(string s) => "'" + (s ?? "").Replace("'", "'\\''") + "'";

        private static bool IsAnyUfwAddress(string? addr)
        {
            string s = (addr ?? "").Trim();
            return s.Length == 0
                || string.Equals(s, "any", StringComparison.OrdinalIgnoreCase)
                || string.Equals(s, "Anywhere", StringComparison.OrdinalIgnoreCase)
                || s == "0.0.0.0/0"
                || s == "::/0";
        }

        private static bool LooksLikeIpOrCidr(string? s)
        {
            string t = (s ?? "").Trim();
            if (t.Length == 0) return false;
            int slash = t.IndexOf('/');
            string ip = slash > 0 ? t.Substring(0, slash) : t;
            return System.Net.IPAddress.TryParse(ip, out _);
        }

        internal static string EscapeRawShellArgs(string rawArgs)
        {
            return string.Join(" ", SplitShellTokens(rawArgs).Select(EscapeShArg));
        }

        private static List<string> SplitShellTokens(string rawArgs)
        {
            var tokens = new List<string>();
            var cur = new StringBuilder();
            bool inSingle = false, inDouble = false, hasToken = false;
            string s = rawArgs ?? string.Empty;

            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (inSingle)
                {
                    if (c == '\'') inSingle = false;
                    else cur.Append(c);
                    hasToken = true;
                }
                else if (inDouble)
                {
                    if (c == '\\' && i + 1 < s.Length) { cur.Append(s[++i]); }
                    else if (c == '"') inDouble = false;
                    else cur.Append(c);
                    hasToken = true;
                }
                else if (char.IsWhiteSpace(c))
                {
                    if (hasToken)
                    {
                        tokens.Add(cur.ToString());
                        cur.Clear();
                        hasToken = false;
                    }
                }
                else if (c == '\'')
                {
                    inSingle = true;
                    hasToken = true;
                }
                else if (c == '"')
                {
                    inDouble = true;
                    hasToken = true;
                }
                else if (c == '\\' && i + 1 < s.Length)
                {
                    cur.Append(s[++i]);
                    hasToken = true;
                }
                else
                {
                    cur.Append(c);
                    hasToken = true;
                }
            }
            if (hasToken) tokens.Add(cur.ToString());
            return tokens;
        }

        private static List<string> SplitLines(string raw)
        {
            var list = new List<string>();
            foreach (string l in (raw ?? "").Replace("\r\n", "\n").Split('\n'))
                list.Add(l);
            return list;
        }

        private static void SplitProbeSections(string raw, out string osPart, out string ufwPart, out string ufwAddedPart, out string fwdPart)
        {
            osPart = ufwPart = ufwAddedPart = fwdPart = string.Empty;
            string s = raw ?? string.Empty;
            int iOs = s.IndexOf("===OS===", StringComparison.Ordinal);
            int iUfw = s.IndexOf("===UFW===", StringComparison.Ordinal);
            int iUfwAdd = s.IndexOf("===UFW_ADDED===", StringComparison.Ordinal);
            int iFwd = s.IndexOf("===FWD===", StringComparison.Ordinal);

            if (iOs >= 0 && iUfw > iOs) osPart = s.Substring(iOs + 8, iUfw - (iOs + 8));
            if (iUfw >= 0 && iUfwAdd > iUfw) ufwPart = s.Substring(iUfw + 9, iUfwAdd - (iUfw + 9));
            if (iUfwAdd >= 0 && iFwd > iUfwAdd) ufwAddedPart = s.Substring(iUfwAdd + 15, iFwd - (iUfwAdd + 15));
            if (iFwd >= 0) fwdPart = s.Substring(iFwd + 9);
        }
    }
}
