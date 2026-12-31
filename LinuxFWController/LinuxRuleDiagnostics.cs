using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;

namespace LinuxFWController
{
    internal static class LinuxRuleDiagnostics
    {
        internal static bool IsMatchedByAllowRule(LinuxFwServerConfig cfg, BlockLogEntry entry)
        {
            if (string.Equals(cfg.Mode, "Disabled", StringComparison.OrdinalIgnoreCase)
                || string.Equals(cfg.Mode, "Learning", StringComparison.OrdinalIgnoreCase))
                return true;

            bool isOut = string.Equals(entry.Direction, "Out", StringComparison.OrdinalIgnoreCase);
            if (string.Equals(cfg.Mode, "AllowOutgoing", StringComparison.OrdinalIgnoreCase) && isOut)
                return true;

            foreach (var ex in cfg.AppExceptions)
            {
                if (ex.Disabled) continue;
                if (ex.ExpiresAtUtc.HasValue && DateTime.UtcNow > ex.ExpiresAtUtc.Value) continue;
                if (!SubjectMatches(ex, entry)) continue;
                if (string.Equals(ex.PolicyKind, "HardBlock", StringComparison.OrdinalIgnoreCase)) return false;
                if (string.Equals(ex.PolicyKind, "NoRestrictions", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(ex.PolicyKind, "UnrestrictedTcpUdp", StringComparison.OrdinalIgnoreCase))
                    return true;
                if (string.Equals(ex.PolicyKind, "OutboundOnly", StringComparison.OrdinalIgnoreCase) && isOut)
                    return true;
                if (string.Equals(ex.PolicyKind, "OnlySpecifiedPorts", StringComparison.OrdinalIgnoreCase))
                {
                    int p = entry.TargetRulePort;
                    bool isTcp = string.Equals(entry.Protocol, "TCP", StringComparison.OrdinalIgnoreCase);
                    string spec = isOut ? (isTcp ? ex.OutTcpPorts ?? "" : ex.OutUdpPorts ?? "") : (isTcp ? ex.InTcpPorts ?? "" : ex.InUdpPorts ?? "");
                    if (MatchesPortSpec(p, spec)) return true;
                }
                if (string.Equals(ex.PolicyKind, "RuleList", StringComparison.OrdinalIgnoreCase) && ex.Rules != null)
                {
                    foreach (var r in ex.Rules)
                    {
                        if (r.Disabled) continue;
                        if (!string.Equals(r.Direction, "InOut", StringComparison.OrdinalIgnoreCase)
                            && !string.Equals(r.Direction, entry.Direction, StringComparison.OrdinalIgnoreCase))
                            continue;
                        if (!ProtoMatches(r.Protocol, entry.Protocol))
                            continue;
                        if (!string.IsNullOrEmpty(r.RemoteAddresses) && !MatchesAddr(entry.RemoteIP, r.RemoteAddresses!))
                            continue;
                        if (!string.IsNullOrEmpty(r.LocalPorts) && !MatchesPortSpec(entry.LocalPort, r.LocalPorts!))
                            continue;
                        if (!string.IsNullOrEmpty(r.RemotePorts) && !MatchesPortSpec(entry.RemotePort, r.RemotePorts!))
                            continue;
                        return string.Equals(r.Action, "Allow", StringComparison.OrdinalIgnoreCase);
                    }
                }
            }
            return false;
        }

        private static bool ProtoMatches(string ruleProto, string entryProto)
        {
            if (string.IsNullOrWhiteSpace(ruleProto) || string.Equals(ruleProto, "any", StringComparison.OrdinalIgnoreCase) || ruleProto == "*")
                return true;
            if (string.Equals(ruleProto, "tcpudp", StringComparison.OrdinalIgnoreCase))
                return string.Equals(entryProto, "TCP", StringComparison.OrdinalIgnoreCase) || string.Equals(entryProto, "UDP", StringComparison.OrdinalIgnoreCase);
            return string.Equals(ruleProto, entryProto, StringComparison.OrdinalIgnoreCase);
        }

        private static bool SubjectMatches(AppException ex, BlockLogEntry entry)
        {
            if (string.Equals(ex.SubjectKind, "Global", StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(ex.SubjectKind, "Executable", StringComparison.OrdinalIgnoreCase))
                return !string.IsNullOrEmpty(entry.ExePath) && string.Equals(ex.Target, entry.ExePath, StringComparison.OrdinalIgnoreCase);
            if (string.Equals(ex.SubjectKind, "Service", StringComparison.OrdinalIgnoreCase))
                return !string.IsNullOrEmpty(entry.ServiceUnit) && string.Equals(ex.Target.Replace(".service", ""), entry.ServiceUnit.Replace(".service", ""), StringComparison.OrdinalIgnoreCase);
            if (string.Equals(ex.SubjectKind, "User", StringComparison.OrdinalIgnoreCase))
                return !string.IsNullOrEmpty(entry.UserName) && string.Equals(ex.Target, entry.UserName, StringComparison.OrdinalIgnoreCase);
            return false;
        }

        internal static bool MatchesPortSpec(int port, string spec)
        {
            if (string.IsNullOrWhiteSpace(spec)) return false;
            if (spec.Trim() == "*") return true;
            if (port <= 0) return false;
            foreach (string part in spec.Split(','))
            {
                string t = part.Trim();
                if (t == "*") return true;
                if (int.TryParse(t, NumberStyles.Integer, CultureInfo.InvariantCulture, out int single) && single == port) return true;
                var rng = t.Replace(':', '-').Split('-');
                if (rng.Length == 2 && int.TryParse(rng[0], out int lo) && int.TryParse(rng[1], out int hi) && port >= lo && port <= hi) return true;
            }
            return false;
        }

        internal static bool MatchesAddr(string ipStr, string pattern)
        {
            if (string.IsNullOrWhiteSpace(pattern) || pattern == "*" || pattern.Equals("any", StringComparison.OrdinalIgnoreCase) || pattern.Equals("Anywhere", StringComparison.OrdinalIgnoreCase))
                return true;
            if (!IPAddress.TryParse(ipStr?.Trim(), out var ip)) return false;
            foreach (string tok in pattern.Split(','))
            {
                string t = tok.Trim();
                if (t.Length == 0) continue;
                if (t == "*" || t.Equals("any", StringComparison.OrdinalIgnoreCase) || t.Equals("Anywhere", StringComparison.OrdinalIgnoreCase))
                    return true;
                if (t.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase) || t.Equals("LAN", StringComparison.OrdinalIgnoreCase))
                {
                    var nk = Utils.ClassifyIp(ipStr!);
                    if (nk == RemoteNetworkKind.Local || nk == RemoteNetworkKind.Loopback) return true;
                    continue;
                }
                if (t.IndexOf('/') >= 0 && MatchesCidr(ip, t)) return true;
                if (IPAddress.TryParse(t, out var exact) && exact.Equals(ip)) return true;
            }
            return false;
        }

        private static bool MatchesCidr(IPAddress ip, string cidr)
        {
            var parts = cidr.Split('/');
            if (parts.Length != 2 || !IPAddress.TryParse(parts[0].Trim(), out var netIp) || !int.TryParse(parts[1].Trim(), out int bits))
                return false;
            byte[] a = ip.GetAddressBytes();
            byte[] b = netIp.GetAddressBytes();
            if (a.Length != b.Length || bits < 0 || bits > a.Length * 8) return false;
            int fullBytes = bits / 8;
            for (int i = 0; i < fullBytes; ++i)
                if (a[i] != b[i]) return false;
            int rem = bits % 8;
            if (rem > 0)
            {
                byte mask = (byte)(0xFF << (8 - rem));
                if ((a[fullBytes] & mask) != (b[fullBytes] & mask)) return false;
            }
            return true;
        }

        internal static string GetDedupeKey(BlockLogEntry e) => $"{e.Direction}|{e.Protocol}|{e.ExePath}|{e.RemoteIP}|{e.TargetRulePort}";

        internal static BlockLogEntry? SelectAlertCandidate(
            IEnumerable<BlockLogEntry> logs,
            bool notifyIn,
            bool notifyOut,
            DateTime watermarkUtc,
            HashSet<string> seenIds,
            Dictionary<string, DateTime> cooldownUtc,
            DateTime nowUtc,
            LinuxFwServerConfig? liveConfig = null)
        {
            BlockLogEntry? best = null;
            foreach (var l in logs)
            {
                if (!string.Equals(l.EventType, "BLOCK", StringComparison.OrdinalIgnoreCase)) continue;
                bool isIn = string.Equals(l.Direction, "In", StringComparison.OrdinalIgnoreCase);
                if (isIn && !notifyIn) continue;
                if (!isIn && !notifyOut) continue;
                if (!string.IsNullOrEmpty(l.Id) && seenIds.Contains(l.Id)) continue;
                if (l.TimestampUtc <= watermarkUtc) continue;
                if (cooldownUtc.TryGetValue(GetDedupeKey(l), out var until) && nowUtc < until) continue;
                if (liveConfig != null && IsMatchedByAllowRule(liveConfig, l)) continue;
                if (best == null || l.TimestampUtc > best.TimestampUtc) best = l;
            }
            return best;
        }

        internal static List<BlockLogEntry> SelectAlertBatch(
            IEnumerable<BlockLogEntry> logs,
            bool notifyIn,
            bool notifyOut,
            DateTime watermarkUtc,
            HashSet<string> seenIds,
            Dictionary<string, DateTime> cooldownUtc,
            DateTime nowUtc,
            LinuxFwServerConfig? liveConfig = null,
            int maxCount = 8)
        {
            var res = new List<BlockLogEntry>();
            if ((!notifyIn && !notifyOut) || maxCount <= 0) return res;
            var pickedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var l in logs.OrderByDescending(x => x.TimestampUtc))
            {
                if (!string.Equals(l.EventType, "BLOCK", StringComparison.OrdinalIgnoreCase)) continue;
                bool isIn = string.Equals(l.Direction, "In", StringComparison.OrdinalIgnoreCase);
                if (isIn && !notifyIn) continue;
                if (!isIn && !notifyOut) continue;
                if (!string.IsNullOrEmpty(l.Id) && seenIds.Contains(l.Id)) continue;
                if (l.TimestampUtc <= watermarkUtc) continue;
                string key = GetDedupeKey(l);
                if (pickedKeys.Contains(key)) continue;
                if (cooldownUtc.TryGetValue(key, out var until) && nowUtc < until) continue;
                if (liveConfig != null && IsMatchedByAllowRule(liveConfig, l)) continue;
                pickedKeys.Add(key);
                res.Add(l);
                if (res.Count >= maxCount) break;
            }
            return res;
        }
    }
}
