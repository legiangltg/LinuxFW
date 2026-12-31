using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace LinuxFWController
{
    internal sealed class LanSubnetInfo
    {
        public string InterfaceName { get; set; } = string.Empty;
        public string InterfaceState { get; set; } = string.Empty;
        public string HostIpCidr { get; set; } = string.Empty;
        public string NetworkCidr { get; set; } = string.Empty;
        public bool IsIPv6 { get; set; }
    }

    internal sealed class LanNeighborDevice
    {
        public string IpAddress { get; set; } = string.Empty;
        public string InterfaceName { get; set; } = string.Empty;
        public string MacAddress { get; set; } = string.Empty;
        public string NeighborState { get; set; } = string.Empty;
        public string ActivePortsSummary { get; set; } = string.Empty;
        public string DirectionsSummary { get; set; } = string.Empty;
        public string ActiveAppsSummary { get; set; } = string.Empty;
        public bool IsIPv6 { get; set; }
    }

    internal sealed class LanSpecialPreset
    {
        public string RuleId { get; }
        public string Protocol { get; }
        public string InboundPorts { get; }
        public string OutboundPorts { get; }
        public string TitleEn { get; }
        public string TitleVi { get; }
        public string[] ConflictsWithBlocklistPorts { get; }

        public LanSpecialPreset(string id, string proto, string inPorts, string outPorts, string titleEn, string titleVi, params string[] conflicts)
        {
            RuleId = id;
            Protocol = proto;
            InboundPorts = inPorts;
            OutboundPorts = outPorts;
            TitleEn = titleEn;
            TitleVi = titleVi;
            ConflictsWithBlocklistPorts = conflicts ?? Array.Empty<string>();
        }
    }

    internal static class LanNetworkHelper
    {
        internal static readonly LanSpecialPreset[] SpecialPresets =
        {
            new("lan-special-ssh", "tcp", "22", "22",
                "SSH / SFTP within LAN (TCP 22 / Protected Port)",
                "SSH / SFTP trong mạng LAN (TCP 22 / Cổng SSH)"),
            new("lan-special-smb", "tcpudp", "137,138,139,445", "137,138,139,445",
                "Windows File & Printer Sharing / Samba SMB (TCP 139,445 | UDP 137,138 — LAN Only)",
                "Chia sẻ File / Samba SMB trong LAN (TCP 139,445 | UDP 137,138 — gỡ khỏi Blocklist)",
                "137", "138", "139", "445"),
            new("lan-special-nfs", "tcpudp", "111,2049", "111,2049",
                "Linux NFS File Sharing (TCP/UDP 111, 2049 — LAN Only)",
                "Chia sẻ File Linux NFS trong LAN (TCP/UDP 111, 2049)"),
            new("lan-special-discovery", "udp", "5353,5355", "5353,5355",
                "LAN Network Discovery: mDNS / Avahi / LLMNR (UDP 5353, 5355)",
                "Dò tìm thiết bị LAN Discovery: mDNS / Avahi / LLMNR (UDP 5353, 5355)"),
            new("lan-special-upnp", "udp", "1900", "1900",
                "UPnP / SSDP LAN Device Discovery (UDP 1900 — LAN Only)",
                "UPnP / SSDP Tìm thiết bị trong LAN (UDP 1900 — gỡ khỏi Blocklist)",
                "1900"),
            new("lan-special-cups", "tcp", "631,9100", "631,9100",
                "Network Printers / CUPS & IPP (TCP 631, 9100 — LAN Only)",
                "Máy in mạng / CUPS & Raw Print (TCP 631, 9100)"),
            new("lan-special-monitoring", "tcpudp", "161,10050", "161,10050,10051",
                "LAN Monitoring: Zabbix Agent & SNMP (10050-10051, 161)",
                "Giám sát nội bộ LAN: Zabbix Agent & SNMP (10050-10051, 161)")
        };

        internal static bool TryComputeNetworkCidr(string ipWithPrefix, out string networkCidr, out bool isV6)
        {
            networkCidr = string.Empty;
            isV6 = false;
            if (string.IsNullOrWhiteSpace(ipWithPrefix)) return false;
            string clean = ipWithPrefix.Trim();
            int slash = clean.IndexOf('/');
            if (slash <= 0) return false;
            string ipPart = clean.Substring(0, slash).Trim();
            int pct = ipPart.IndexOf('%');
            if (pct > 0) ipPart = ipPart.Substring(0, pct);
            if (!IPAddress.TryParse(ipPart, out var ip)) return false;
            if (!int.TryParse(clean.Substring(slash + 1).Trim(), out int prefix)) return false;

            byte[] bytes = ip.GetAddressBytes();
            int maxBits = bytes.Length * 8;
            if (prefix < 0 || prefix > maxBits) return false;
            if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal) return false;

            byte[] masked = new byte[bytes.Length];
            int fullBytes = prefix / 8;
            for (int i = 0; i < fullBytes; i++) masked[i] = bytes[i];
            int rem = prefix % 8;
            if (rem > 0 && fullBytes < bytes.Length)
            {
                byte mask = (byte)(0xFF << (8 - rem));
                masked[fullBytes] = (byte)(bytes[fullBytes] & mask);
            }
            var netIp = new IPAddress(masked);
            isV6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
            networkCidr = $"{netIp}/{prefix}";
            return true;
        }

        internal static List<LanSubnetInfo> ExtractSubnets(IEnumerable<RemoteNetInterfaceInfo> interfaces)
        {
            var list = new List<LanSubnetInfo>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (interfaces == null) return list;

            foreach (var iface in interfaces)
            {
                if (string.Equals(iface.Name, "lo", StringComparison.OrdinalIgnoreCase)) continue;
                if (string.IsNullOrWhiteSpace(iface.Addresses)) continue;
                foreach (string tok in iface.Addresses.Split(new[] { ' ', ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (!TryComputeNetworkCidr(tok, out string netCidr, out bool isV6)) continue;
                    var kind = Utils.ClassifyIp(netCidr);
                    if (kind == RemoteNetworkKind.Loopback) continue;
                    string key = $"{iface.Name}|{netCidr}";
                    if (!seen.Add(key)) continue;
                    list.Add(new LanSubnetInfo
                    {
                        InterfaceName = iface.Name,
                        InterfaceState = iface.State,
                        HostIpCidr = tok.Trim(),
                        NetworkCidr = netCidr,
                        IsIPv6 = isV6
                    });
                }
            }
            return list;
        }

        internal static List<LanNeighborDevice> ParseIpNeighborsAndMerge(
            string ipNeighOutput,
            IEnumerable<RemoteConnectionRow>? connections = null)
        {
            var byIp = new Dictionary<string, LanNeighborDevice>(StringComparer.OrdinalIgnoreCase);
            var portSets = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            var dirSets = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
            var appSets = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

            LanNeighborDevice GetOrCreate(string ip, bool isV6)
            {
                if (!byIp.TryGetValue(ip, out var dev))
                {
                    dev = new LanNeighborDevice { IpAddress = ip, IsIPv6 = isV6 };
                    byIp[ip] = dev;
                    portSets[ip] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    dirSets[ip] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    appSets[ip] = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                }
                return dev;
            }

            foreach (string raw in (ipNeighOutput ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                var toks = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (toks.Length == 0) continue;
                string ipStr = toks[0];
                int pct = ipStr.IndexOf('%');
                if (pct > 0) ipStr = ipStr.Substring(0, pct);
                if (!IPAddress.TryParse(ipStr, out var ipObj)) continue;
                if (IPAddress.IsLoopback(ipObj) || ipObj.IsIPv6LinkLocal || ipObj.IsIPv6Multicast) continue;
                if (Utils.ClassifyIp(ipStr) != RemoteNetworkKind.Local) continue;

                var dev = GetOrCreate(ipObj.ToString(), ipObj.AddressFamily == AddressFamily.InterNetworkV6);
                for (int i = 1; i < toks.Length; i++)
                {
                    if (toks[i] == "dev" && i + 1 < toks.Length) { dev.InterfaceName = toks[++i]; }
                    else if (toks[i] == "lladdr" && i + 1 < toks.Length) { dev.MacAddress = toks[++i]; }
                }
                string lastTok = toks[toks.Length - 1];
                if (lastTok is "REACHABLE" or "STALE" or "DELAY" or "PROBE" or "PERMANENT" or "FAILED" or "INCOMPLETE")
                    dev.NeighborState = lastTok;
            }

            if (connections != null)
            {
                foreach (var c in connections)
                {
                    if (c.Network != RemoteNetworkKind.Local) continue;
                    string rIp = (c.RemoteAddress ?? string.Empty).Trim();
                    int pct = rIp.IndexOf('%');
                    if (pct > 0) rIp = rIp.Substring(0, pct);
                    if (!IPAddress.TryParse(rIp, out var ipObj)) continue;
                    string normIp = ipObj.ToString();
                    var dev = GetOrCreate(normIp, ipObj.AddressFamily == AddressFamily.InterNetworkV6);
                    if (string.IsNullOrEmpty(dev.NeighborState)) dev.NeighborState = "ACTIVE";

                    int relevantPort = string.Equals(c.Direction, "In", StringComparison.OrdinalIgnoreCase) ? c.LocalPort : c.RemotePort;
                    if (relevantPort > 0) portSets[normIp].Add($"{relevantPort}/{c.Protocol.ToLowerInvariant()}");
                    dirSets[normIp].Add(string.Equals(c.Direction, "In", StringComparison.OrdinalIgnoreCase) ? "⬇IN" : "⬆OUT");
                    string app = !string.IsNullOrEmpty(c.ServiceUnit) ? c.ServiceUnit : c.ProcessName;
                    if (!string.IsNullOrEmpty(app)) appSets[normIp].Add(app);
                }
            }

            foreach (var kv in byIp)
            {
                kv.Value.ActivePortsSummary = string.Join(", ", portSets[kv.Key].Take(6));
                kv.Value.DirectionsSummary = string.Join(" ", dirSets[kv.Key].OrderBy(x => x));
                kv.Value.ActiveAppsSummary = string.Join(", ", appSets[kv.Key].Take(4));
            }

            return byIp.Values
                .OrderByDescending(d => d.ActivePortsSummary.Length > 0)
                .ThenBy(d => d.IsIPv6)
                .ThenBy(d => d.IpAddress, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        internal static bool IsSpecialPresetEnabled(LinuxFwServerConfig cfg, string ruleId)
            => cfg?.LanRules != null && cfg.LanRules.Any(r => r != null && r.Enabled && string.Equals(r.Id, ruleId, StringComparison.OrdinalIgnoreCase));

        internal static void ApplySpecialPresets(
            LinuxFwServerConfig cfg,
            IEnumerable<string> enabledRuleIds,
            int sshPort,
            bool enableLanOnlyPing)
        {
            var wanted = new HashSet<string>(enabledRuleIds ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            var presetIdSet = new HashSet<string>(SpecialPresets.Select(p => p.RuleId), StringComparer.OrdinalIgnoreCase);
            cfg.LanRules.RemoveAll(r => r != null && presetIdSet.Contains(r.Id));

            var portsToExcludeFromBlocklist = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in SpecialPresets)
            {
                if (!wanted.Contains(p.RuleId)) continue;
                string inPorts = p.InboundPorts;
                string outPorts = p.OutboundPorts;
                if (p.RuleId == "lan-special-ssh" && sshPort > 0 && sshPort != 22)
                {
                    inPorts = $"22,{sshPort}";
                    outPorts = $"22,{sshPort}";
                }
                cfg.LanRules.Insert(0, new LanIpRule
                {
                    Id = p.RuleId,
                    Enabled = true,
                    Address = "LocalSubnet",
                    Protocol = p.Protocol,
                    InboundAction = "Allow",
                    InboundPorts = inPorts,
                    OutboundAction = "Allow",
                    OutboundPorts = outPorts,
                    Note = $"LAN Exception: {p.RuleId.Replace("lan-special-", "").ToUpperInvariant()}"
                });
                foreach (string cp in p.ConflictsWithBlocklistPorts)
                    portsToExcludeFromBlocklist.Add(cp);
            }

            if (portsToExcludeFromBlocklist.Count > 0 && !string.IsNullOrWhiteSpace(cfg.Blocklists.CustomBlockedPorts))
            {
                var kept = cfg.Blocklists.CustomBlockedPorts!
                    .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(s => s.Trim())
                    .Where(s => s.Length > 0 && !portsToExcludeFromBlocklist.Contains(s))
                    .ToList();
                cfg.Blocklists.CustomBlockedPorts = string.Join(",", kept);
            }

            if (enableLanOnlyPing)
            {
                cfg.IcmpPingMode = "BlockInternet";
            }
            else if (string.Equals(cfg.IcmpPingMode, "BlockInternet", StringComparison.OrdinalIgnoreCase))
            {
                cfg.IcmpPingMode = "BlockAll";
            }
        }

        internal static void UpsertSubnetRule(LinuxFwServerConfig cfg, string cidr, bool allowIn, bool allowOut, string ifaceName = "")
        {
            string id = $"lan-subnet-{cidr.Replace('/', '_').Replace(':', '_')}";
            cfg.LanRules.RemoveAll(r => r != null && (string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase) || string.Equals(r.Address?.Trim(), cidr.Trim(), StringComparison.OrdinalIgnoreCase)));
            if (!allowIn && !allowOut) return;
            cfg.LanRules.Insert(0, new LanIpRule
            {
                Id = id,
                Enabled = true,
                Address = cidr.Trim(),
                Protocol = "any",
                InboundAction = allowIn ? "Allow" : "Default",
                OutboundAction = allowOut ? "Allow" : "Default",
                Note = string.IsNullOrWhiteSpace(ifaceName) ? $"LAN Subnet ({cidr})" : $"LAN Subnet {ifaceName} ({cidr})"
            });
        }
    }
}
