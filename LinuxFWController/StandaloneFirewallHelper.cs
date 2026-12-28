using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace LinuxFWController
{
    internal sealed class UfwRuleEntry
    {
        public int RuleNumber { get; set; }
        public string To { get; set; } = string.Empty;
        public string Action { get; set; } = string.Empty;    // ALLOW | DENY | REJECT | LIMIT
        public string Direction { get; set; } = "IN";         // IN | OUT | FWD | ROUTE
        public string From { get; set; } = "Anywhere";
        public string Comment { get; set; } = string.Empty;
        public bool IsV6 { get; set; }
        public string RawLine { get; set; } = string.Empty;
    }

    internal sealed class UfwStateSnapshot
    {
        public bool Installed { get; set; }
        public bool Active { get; set; }
        public string DefaultIncoming { get; set; } = "deny";
        public string DefaultOutgoing { get; set; } = "allow";
        public string DefaultRouted { get; set; } = "disabled";
        public string Logging { get; set; } = "on (low)";
        public List<UfwRuleEntry> Rules { get; set; } = new();
        public string RawVerbose { get; set; } = string.Empty;
        public string RawAdded { get; set; } = string.Empty;
    }

    internal sealed class FirewalldZoneDetails
    {
        public string Name { get; set; } = string.Empty;
        public bool IsActive { get; set; }
        public bool IsDefault { get; set; }
        public string Target { get; set; } = "default";
        public bool Masquerade { get; set; }
        public List<string> Interfaces { get; set; } = new();
        public List<string> Sources { get; set; } = new();
        public List<string> Services { get; set; } = new();
        public List<string> Ports { get; set; } = new();
        public List<string> ForwardPorts { get; set; } = new();
        public List<string> RichRules { get; set; } = new();
        public string RawBlock { get; set; } = string.Empty;
    }

    internal sealed class FirewalldStateSnapshot
    {
        public bool Installed { get; set; }
        public bool Running { get; set; }
        public bool EnabledAtBoot { get; set; }
        public string DefaultZone { get; set; } = "public";
        public List<string> ActiveZones { get; set; } = new();
        public List<string> AllZones { get; set; } = new();
        public List<string> AvailableServices { get; set; } = new();
        public Dictionary<string, FirewalldZoneDetails> Zones { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public string RawAllZones { get; set; } = string.Empty;
    }

    internal static class StandaloneFirewallHelper
    {
        internal const string UfwProbeScript =
            "echo '===UFW_INST==='; (command -v ufw >/dev/null 2>&1 && echo '1' || echo '0'); " +
            "echo '===UFW_STAT==='; LC_ALL=C ufw status numbered 2>/dev/null || true; " +
            "echo '===UFW_VERB==='; LC_ALL=C ufw status verbose 2>/dev/null || true; " +
            "echo '===UFW_ADDED==='; LC_ALL=C ufw show added 2>/dev/null || true";

        internal const string FirewalldProbeScript =
            "echo '===FWD_INST==='; ((command -v firewall-cmd >/dev/null 2>&1 || command -v firewall-offline-cmd >/dev/null 2>&1) && echo '1' || echo '0'); " +
            "echo '===FWD_RUN==='; (firewall-cmd --state >/dev/null 2>&1 && echo '1' || echo '0'); " +
            "echo '===FWD_EN==='; (systemctl is-enabled firewalld 2>/dev/null || true); " +
            "echo '===FWD_DEF==='; (LC_ALL=C firewall-cmd --get-default-zone 2>/dev/null || LC_ALL=C firewall-offline-cmd --get-default-zone 2>/dev/null || true); " +
            "echo '===FWD_ACT==='; (LC_ALL=C firewall-cmd --get-active-zones 2>/dev/null || true); " +
            "echo '===FWD_ZONES==='; (LC_ALL=C firewall-cmd --get-zones 2>/dev/null || LC_ALL=C firewall-offline-cmd --get-zones 2>/dev/null || true); " +
            "echo '===FWD_LISTALL==='; (LC_ALL=C firewall-cmd --list-all-zones 2>/dev/null || LC_ALL=C firewall-offline-cmd --list-all-zones 2>/dev/null || true); " +
            "echo '===FWD_SVCS==='; (LC_ALL=C firewall-cmd --get-services 2>/dev/null || LC_ALL=C firewall-offline-cmd --get-services 2>/dev/null || true)";

        private static readonly Regex UfwNumRx = new(
            @"^\[\s*(\d+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD|ROUTE))?\s+(.+?)(?:\s+#\s*(.*))?$",
            RegexOptions.Compiled);

        private static readonly Regex DefaultPolicyRx = new(
            @"(\S+)\s*\((incoming|outgoing|routed)\)",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        internal static UfwStateSnapshot ParseUfwDetails(string raw)
        {
            var snap = new UfwStateSnapshot();
            string sInst = ExtractSection(raw, "===UFW_INST===", "===UFW_STAT===");
            string sStat = ExtractSection(raw, "===UFW_STAT===", "===UFW_VERB===");
            string sVerb = ExtractSection(raw, "===UFW_VERB===", "===UFW_ADDED===");
            string sAdded = ExtractSection(raw, "===UFW_ADDED===", null);

            snap.Installed = sInst.Trim() == "1";
            snap.RawVerbose = sVerb.Trim();
            snap.RawAdded = sAdded.Trim();

            foreach (string rawLine in SplitLines(sVerb + "\n" + sStat))
            {
                string t = rawLine.Trim();
                if (t.StartsWith("Status:", StringComparison.OrdinalIgnoreCase))
                {
                    if (t.IndexOf("active", StringComparison.OrdinalIgnoreCase) >= 0 && t.IndexOf("inactive", StringComparison.OrdinalIgnoreCase) < 0)
                        snap.Active = true;
                }
                else if (t.StartsWith("Default:", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (Match m in DefaultPolicyRx.Matches(t))
                    {
                        string val = m.Groups[1].Value.ToLowerInvariant();
                        switch (m.Groups[2].Value.ToLowerInvariant())
                        {
                            case "incoming": snap.DefaultIncoming = val; break;
                            case "outgoing": snap.DefaultOutgoing = val; break;
                            case "routed": snap.DefaultRouted = val; break;
                        }
                    }
                }
                else if (t.StartsWith("Logging:", StringComparison.OrdinalIgnoreCase))
                {
                    snap.Logging = t.Substring("Logging:".Length).Trim();
                }
            }

            foreach (string rawLine in SplitLines(sStat))
            {
                string t = rawLine.Trim();
                var m = UfwNumRx.Match(t);
                if (!m.Success) continue;

                int num = int.TryParse(m.Groups[1].Value, out int n) ? n : 0;
                string toPart = m.Groups[2].Value.Trim();
                string act = m.Groups[3].Value.ToUpperInvariant();
                string dir = string.IsNullOrEmpty(m.Groups[4].Value) ? "IN" : m.Groups[4].Value.ToUpperInvariant();
                string fromPart = m.Groups[5].Value.Trim();
                string comment = m.Groups[6].Value.Trim();

                bool isV6 = toPart.IndexOf("(v6)", StringComparison.OrdinalIgnoreCase) >= 0
                    || fromPart.IndexOf("(v6)", StringComparison.OrdinalIgnoreCase) >= 0;
                if (fromPart.EndsWith("(out)", StringComparison.OrdinalIgnoreCase))
                {
                    dir = "OUT";
                    fromPart = fromPart.Substring(0, fromPart.Length - 5).Trim();
                }

                snap.Rules.Add(new UfwRuleEntry
                {
                    RuleNumber = num,
                    To = toPart.Replace("(v6)", "").Trim(),
                    Action = act,
                    Direction = dir,
                    From = fromPart.Replace("(v6)", "").Trim(),
                    Comment = comment,
                    IsV6 = isV6,
                    RawLine = t
                });
            }

            if (snap.Rules.Count == 0 && !string.IsNullOrWhiteSpace(sAdded))
            {
                foreach (string rawLine in SplitLines(sAdded))
                {
                    string t = rawLine.Trim();
                    if (!t.StartsWith("ufw ", StringComparison.Ordinal) || t.StartsWith("ufw (null)", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (NativeFirewallHelper.TryParseUfwShowAddedLine(t, out bool isLan, out var gr, out var lr, out _))
                    {
                        if (isLan)
                        {
                            snap.Rules.Add(new UfwRuleEntry
                            {
                                RuleNumber = 0,
                                To = "Anywhere",
                                Action = string.Equals(lr.InboundAction, "Block", StringComparison.OrdinalIgnoreCase) ? "DENY" : "ALLOW",
                                Direction = lr.OutboundAction != "Default" ? "OUT" : "IN",
                                From = lr.Address,
                                Comment = lr.Note ?? "",
                                RawLine = t
                            });
                        }
                        else
                        {
                            string p = !string.IsNullOrEmpty(gr.LocalPorts) ? gr.LocalPorts! : (gr.RemotePorts ?? "Anywhere");
                            if (!string.IsNullOrEmpty(gr.Protocol) && gr.Protocol != "any" && p != "Anywhere")
                                p = $"{p}/{gr.Protocol}";
                            snap.Rules.Add(new UfwRuleEntry
                            {
                                RuleNumber = 0,
                                To = p,
                                Action = gr.Action == "Block" ? "DENY" : (!string.IsNullOrEmpty(gr.RateLimit) ? "LIMIT" : "ALLOW"),
                                Direction = string.Equals(gr.Direction, "Out", StringComparison.OrdinalIgnoreCase) ? "OUT" : "IN",
                                From = string.IsNullOrEmpty(gr.RemoteAddresses) ? "Anywhere" : gr.RemoteAddresses!,
                                Comment = gr.Name ?? "",
                                RawLine = t
                            });
                        }
                    }
                    else
                    {
                        snap.Rules.Add(new UfwRuleEntry
                        {
                            RuleNumber = 0,
                            To = t.Substring(4).Trim(),
                            Action = "RULE",
                            Direction = t.StartsWith("ufw route ", StringComparison.Ordinal) ? "ROUTE" : "IN",
                            From = "-",
                            RawLine = t
                        });
                    }
                }
            }

            return snap;
        }

        internal static List<string> BuildUfwDeleteByNumbersCommands(IEnumerable<int> ruleNumbers)
        {
            var cmds = new List<string>();
            foreach (int num in ruleNumbers.Where(x => x > 0).Distinct().OrderByDescending(x => x))
                cmds.Add($"ufw --force delete {num}");
            return cmds;
        }

        internal static string BuildUfwAddCommand(
            string action,
            string direction,
            string proto,
            string fromIp,
            string toIp,
            string port,
            string iface,
            string comment)
        {
            var args = new List<string>();
            string dir = (direction ?? "in").Trim().ToLowerInvariant();
            if (dir == "route" || dir == "fwd")
                args.Add("route");

            string act = (action ?? "allow").Trim().ToLowerInvariant();
            if (act != "allow" && act != "deny" && act != "reject" && act != "limit")
                act = "allow";
            args.Add(act);

            string cleanIface = (iface ?? "").Trim();
            if (dir == "out")
            {
                args.Add("out");
                if (!string.IsNullOrEmpty(cleanIface)) { args.Add("on"); args.Add(cleanIface); }
            }
            else if (dir == "in")
            {
                args.Add("in");
                if (!string.IsNullOrEmpty(cleanIface)) { args.Add("on"); args.Add(cleanIface); }
            }
            else if (!string.IsNullOrEmpty(cleanIface))
            {
                args.Add("in");
                args.Add("on");
                args.Add(cleanIface);
            }

            string fromClean = string.IsNullOrWhiteSpace(fromIp) || fromIp.Trim() == "*" ? "any" : fromIp.Trim();
            string toClean = string.IsNullOrWhiteSpace(toIp) || toIp.Trim() == "*" ? "any" : toIp.Trim();
            string portClean = (port ?? "").Trim().Replace('-', ':');
            if (portClean == "*") portClean = "";
            string protoClean = (proto ?? "any").Trim().ToLowerInvariant();

            if (fromClean != "any" || toClean != "any" || !string.IsNullOrEmpty(portClean) || protoClean == "tcp" || protoClean == "udp")
            {
                args.Add("from");
                args.Add(fromClean);
                args.Add("to");
                args.Add(toClean);
                if (!string.IsNullOrEmpty(portClean))
                {
                    args.Add("port");
                    args.Add(portClean);
                }
                if (protoClean == "tcp" || protoClean == "udp")
                {
                    args.Add("proto");
                    args.Add(protoClean);
                }
            }

            string cmt = (comment ?? "").Trim();
            if (!string.IsNullOrEmpty(cmt))
            {
                args.Add("comment");
                args.Add(cmt);
            }

            return "ufw " + string.Join(" ", args.Select(NativeFirewallHelper.EscapeShArg));
        }

        internal static string BuildUfwDefaultPolicyCommand(string incoming, string outgoing, string routed)
        {
            string Norm(string s, string def)
            {
                string t = (s ?? def).Trim().ToLowerInvariant();
                return (t == "allow" || t == "deny" || t == "reject" || t == "disabled") ? t : def;
            }
            string inc = Norm(incoming, "deny");
            string outp = Norm(outgoing, "allow");
            string rt = Norm(routed, "disabled");
            var cmds = new List<string>
            {
                $"ufw default {inc} incoming",
                $"ufw default {outp} outgoing"
            };
            if (rt == "allow" || rt == "deny" || rt == "reject")
                cmds.Add($"ufw default {rt} routed");
            return string.Join(" && ", cmds);
        }

        internal static FirewalldStateSnapshot ParseFirewalldDetails(string raw)
        {
            var snap = new FirewalldStateSnapshot();
            string sInst = ExtractSection(raw, "===FWD_INST===", "===FWD_RUN===");
            string sRun = ExtractSection(raw, "===FWD_RUN===", "===FWD_EN===");
            string sEn = ExtractSection(raw, "===FWD_EN===", "===FWD_DEF===");
            string sDef = ExtractSection(raw, "===FWD_DEF===", "===FWD_ACT===");
            string sAct = ExtractSection(raw, "===FWD_ACT===", "===FWD_ZONES===");
            string sZones = ExtractSection(raw, "===FWD_ZONES===", "===FWD_LISTALL===");
            string sList = ExtractSection(raw, "===FWD_LISTALL===", "===FWD_SVCS===");
            string sSvcs = ExtractSection(raw, "===FWD_SVCS===", null);

            snap.Installed = sInst.Trim() == "1";
            snap.Running = sRun.Trim() == "1";
            snap.EnabledAtBoot = string.Equals(sEn.Trim(), "enabled", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrWhiteSpace(sDef)) snap.DefaultZone = sDef.Trim();
            snap.RawAllZones = sList.Trim();

            foreach (string z in sZones.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                snap.AllZones.Add(z.Trim());
            foreach (string sv in sSvcs.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                snap.AvailableServices.Add(sv.Trim());

            foreach (string line in SplitLines(sAct))
            {
                string t = line.Trim();
                if (t.Length == 0 || line.StartsWith(" ") || line.StartsWith("\t")) continue;
                snap.ActiveZones.Add(t);
            }

            FirewalldZoneDetails? cur = null;
            var curRaw = new StringBuilder();
            bool inRich = false, inForward = false;

            void FlushZone()
            {
                if (cur == null) return;
                cur.RawBlock = curRaw.ToString().Trim();
                snap.Zones[cur.Name] = cur;
                cur = null;
                curRaw.Clear();
            }

            foreach (string line in SplitLines(sList))
            {
                if (line.Length > 0 && !char.IsWhiteSpace(line[0]) && !line.Contains(":"))
                {
                    FlushZone();
                    string header = line.Trim();
                    int sp = header.IndexOf(' ');
                    string zName = sp > 0 ? header.Substring(0, sp).Trim() : header;
                    cur = new FirewalldZoneDetails
                    {
                        Name = zName,
                        IsDefault = header.IndexOf("(default", StringComparison.OrdinalIgnoreCase) >= 0 || string.Equals(zName, snap.DefaultZone, StringComparison.OrdinalIgnoreCase),
                        IsActive = header.IndexOf("(active", StringComparison.OrdinalIgnoreCase) >= 0 || snap.ActiveZones.Contains(zName, StringComparer.OrdinalIgnoreCase)
                    };
                    curRaw.AppendLine(line);
                    inRich = false;
                    inForward = false;
                    continue;
                }
                if (cur == null) continue;
                curRaw.AppendLine(line);
                string t = line.Trim();
                if (t.Length == 0) continue;

                if (t.StartsWith("rich rules:", StringComparison.OrdinalIgnoreCase)) { inRich = true; inForward = false; continue; }
                if (t.StartsWith("forward-ports:", StringComparison.OrdinalIgnoreCase)) { inForward = true; inRich = false; AddSpaceTokens(t.Substring("forward-ports:".Length), cur.ForwardPorts); continue; }

                if (t.Contains(":") && !t.StartsWith("rule ", StringComparison.OrdinalIgnoreCase))
                {
                    inRich = false;
                    inForward = false;
                    int col = t.IndexOf(':');
                    string key = t.Substring(0, col).Trim().ToLowerInvariant();
                    string val = t.Substring(col + 1).Trim();
                    switch (key)
                    {
                        case "target": cur.Target = string.IsNullOrEmpty(val) ? "default" : val; break;
                        case "interfaces": AddSpaceTokens(val, cur.Interfaces); break;
                        case "sources": AddSpaceTokens(val, cur.Sources); break;
                        case "services": AddSpaceTokens(val, cur.Services); break;
                        case "ports": AddSpaceTokens(val, cur.Ports); break;
                        case "masquerade": cur.Masquerade = string.Equals(val, "yes", StringComparison.OrdinalIgnoreCase); break;
                    }
                    continue;
                }

                if (inRich && t.StartsWith("rule ", StringComparison.Ordinal))
                    cur.RichRules.Add(t);
                else if (inForward)
                    cur.ForwardPorts.Add(t);
            }
            FlushZone();

            if (snap.AllZones.Count == 0 && snap.Zones.Count > 0)
                snap.AllZones.AddRange(snap.Zones.Keys);

            return snap;
        }

        internal static string BuildFwdZoneOpCommand(bool running, string zone, string flag, bool reloadIfRunning = true)
        {
            string zArg = NativeFirewallHelper.EscapeShArg(string.IsNullOrWhiteSpace(zone) ? "public" : zone.Trim());
            string fArg = NativeFirewallHelper.EscapeShArg(flag);
            string baseCmd = running
                ? $"firewall-cmd --permanent --zone={zArg} {fArg}"
                : $"firewall-offline-cmd --zone={zArg} {fArg}";
            if (running && reloadIfRunning)
                baseCmd += " && firewall-cmd --reload";
            return baseCmd;
        }

        internal static string BuildFwdRichRuleText(string family, string sourceIp, string port, string proto, string action, string rateLimit)
        {
            string fam = string.Equals(family, "ipv6", StringComparison.OrdinalIgnoreCase) ? "ipv6" : "ipv4";
            var parts = new List<string> { $"rule family=\"{fam}\"" };
            string src = (sourceIp ?? "").Trim();
            if (!string.IsNullOrEmpty(src) && src != "*" && !string.Equals(src, "any", StringComparison.OrdinalIgnoreCase))
                parts.Add($"source address=\"{src}\"");

            string pt = (port ?? "").Trim().Replace(':', '-');
            string pr = (proto ?? "tcp").Trim().ToLowerInvariant();
            if (!string.IsNullOrEmpty(pt) && pt != "*" && (pr == "tcp" || pr == "udp"))
                parts.Add($"port port=\"{pt}\" protocol=\"{pr}\"");

            string act = (action ?? "accept").Trim().ToLowerInvariant();
            if (act != "accept" && act != "drop" && act != "reject") act = "accept";
            parts.Add(act);

            string rl = (rateLimit ?? "").Trim();
            if (!string.IsNullOrEmpty(rl))
                parts.Add($"limit value=\"{rl}\"");

            return string.Join(" ", parts);
        }

        private static void AddSpaceTokens(string val, List<string> dst)
        {
            foreach (string tok in val.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
                dst.Add(tok.Trim());
        }

        private static string ExtractSection(string raw, string startMarker, string? endMarker)
        {
            string s = raw ?? string.Empty;
            int iStart = s.IndexOf(startMarker, StringComparison.Ordinal);
            if (iStart < 0) return string.Empty;
            int bodyStart = iStart + startMarker.Length;
            if (string.IsNullOrEmpty(endMarker)) return s.Substring(bodyStart);
            int iEnd = s.IndexOf(endMarker, bodyStart, StringComparison.Ordinal);
            return iEnd < 0 ? s.Substring(bodyStart) : s.Substring(bodyStart, iEnd - bodyStart);
        }

        private static IEnumerable<string> SplitLines(string raw) =>
            (raw ?? string.Empty).Replace("\r\n", "\n").Split('\n');
    }
}
