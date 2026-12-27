using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;

namespace LinuxFWController
{
    internal static class LinuxParsers
    {
        private static readonly Regex SsLineRx = new(@"^(tcp|udp|tcp6|udp6)\s+(\S+)\s+\d+\s+\d+\s+(\S+)\s+(\S+)(.*)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
        private static readonly Regex SsUserRx = new("users:\\(\\(\"([^\"]+)\",pid=(\\d+)", RegexOptions.Compiled);
        private static readonly Regex BytesAckedRx = new(@"bytes_acked:(\d+)", RegexOptions.Compiled);
        private static readonly Regex BytesRecvRx = new(@"bytes_received:(\d+)", RegexOptions.Compiled);

        internal static Dictionary<int, RemoteProcessMeta> ParsePsWithExe(string psOut, string exeOut)
        {
            var exeMap = new Dictionary<int, string>();
            foreach (string raw in (exeOut ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
            {
                int sp = raw.IndexOf(' ');
                if (sp > 0 && int.TryParse(raw.Substring(0, sp).Trim(), out int pid))
                    exeMap[pid] = raw.Substring(sp + 1).Replace(" (deleted)", string.Empty).Trim();
            }

            var map = new Dictionary<int, RemoteProcessMeta>();
            foreach (string raw in (psOut ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 4 || !int.TryParse(parts[0], out int pid)) continue;
                int.TryParse(parts[1], out int ppid);
                string user = parts[2];
                string col3 = parts[3];
                string unit = col3.EndsWith(".service", StringComparison.OrdinalIgnoreCase) ? col3 : string.Empty;
                int cmdIdx = (unit.Length > 0 || col3 == "-") ? 4 : 3;
                string cmd = parts.Length > cmdIdx ? string.Join(" ", parts, cmdIdx, parts.Length - cmdIdx) : string.Empty;
                exeMap.TryGetValue(pid, out string? exePath);
                if (string.IsNullOrEmpty(exePath) && cmd.Length > 0)
                    exePath = cmd.Split(' ')[0];

                map[pid] = new RemoteProcessMeta { Pid = pid, ParentPid = ppid, User = user, UnitName = unit, ExePath = exePath ?? string.Empty, CommandLine = cmd };
            }
            return map;
        }

        internal static List<RemoteConnectionRow> ParseSsConnections(
            string ssOutput,
            Dictionary<int, RemoteProcessMeta> psMap,
            Dictionary<string, (long Tx, long Rx)>? prevBytes,
            double elapsedSec,
            out Dictionary<string, (long Tx, long Rx)> currentBytes)
        {
            var rows = new List<RemoteConnectionRow>();
            currentBytes = new Dictionary<string, (long Tx, long Rx)>(StringComparer.Ordinal);
            if (string.IsNullOrWhiteSpace(ssOutput)) return rows;

            RemoteConnectionRow? lastRow = null;
            DateTime now = DateTime.Now;

            foreach (string raw in ssOutput.Replace("\r\n", "\n").Split('\n'))
            {
                if (raw.Length > 0 && char.IsWhiteSpace(raw[0]) && lastRow != null)
                {
                    var mAck = BytesAckedRx.Match(raw);
                    var mRcv = BytesRecvRx.Match(raw);
                    long txVal = mAck.Success && long.TryParse(mAck.Groups[1].Value, out var t1) ? t1 : 0;
                    long rxVal = mRcv.Success && long.TryParse(mRcv.Groups[1].Value, out var r1) ? r1 : 0;
                    lastRow.BytesSent = txVal;
                    lastRow.BytesReceived = rxVal;
                    string key = $"{lastRow.Protocol}|{lastRow.LocalAddress}:{lastRow.LocalPort}|{lastRow.RemoteAddress}:{lastRow.RemotePort}";
                    currentBytes[key] = (txVal, rxVal);
                    if (prevBytes != null && prevBytes.TryGetValue(key, out var prev) && elapsedSec > 0.1)
                    {
                        lastRow.SendBps = (long)(Math.Max(0, txVal - prev.Tx) / elapsedSec);
                        lastRow.RecvBps = (long)(Math.Max(0, rxVal - prev.Rx) / elapsedSec);
                    }
                    continue;
                }

                string trimmed = raw.Trim();
                var m = SsLineRx.Match(trimmed);
                if (!m.Success) continue;

                string proto = m.Groups[1].Value.ToUpperInvariant().Replace("6", string.Empty);
                string state = m.Groups[2].Value;
                SplitEndpoint(m.Groups[3].Value, out string lAddr, out int lPort);
                SplitEndpoint(m.Groups[4].Value, out string rAddr, out int rPort);

                int pid = 0; string procName = string.Empty;
                var um = SsUserRx.Match(m.Groups[5].Value);
                if (um.Success) { procName = um.Groups[1].Value; int.TryParse(um.Groups[2].Value, out pid); }

                psMap.TryGetValue(pid, out var pm);
                bool isListen = string.Equals(state, "LISTEN", StringComparison.OrdinalIgnoreCase) || string.Equals(state, "UNCONN", StringComparison.OrdinalIgnoreCase);
                string dir = isListen ? "In" : ((lPort > 0 && lPort < 32768 && (rPort >= 32768 || rPort == 0)) ? "In" : "Out");

                lastRow = new RemoteConnectionRow
                {
                    Pid = pid,
                    ParentPid = pm?.ParentPid ?? 0,
                    ProcessName = string.IsNullOrEmpty(procName) ? (pid > 0 ? $"pid:{pid}" : "kernel") : procName,
                    ExePath = pm?.ExePath ?? string.Empty,
                    ServiceUnit = pm?.UnitName ?? string.Empty,
                    Protocol = proto,
                    LocalPort = lPort,
                    LocalAddress = lAddr,
                    RemotePort = rPort,
                    RemoteAddress = rAddr,
                    Network = Utils.ClassifyIp(rAddr),
                    Direction = dir,
                    State = state,
                    Timestamp = now,
                    UserName = pm?.User ?? string.Empty,
                    CommandLine = pm?.CommandLine ?? string.Empty
                };
                rows.Add(lastRow);
            }
            return rows;
        }

        private static void SplitEndpoint(string ep, out string addr, out int port)
        {
            addr = string.Empty; port = 0;
            string s = (ep ?? string.Empty).Trim();
            int pct = s.IndexOf('%');
            int colon = s.LastIndexOf(':');
            if (pct > 0 && pct < colon) s = s.Substring(0, pct) + s.Substring(colon);
            colon = s.LastIndexOf(':');
            if (colon <= 0) { addr = s; return; }
            addr = s.Substring(0, colon).Trim('[', ']');
            if (addr == "*" || addr == "0.0.0.0") addr = "0.0.0.0";
            if (s.Substring(colon + 1) != "*") int.TryParse(s.Substring(colon + 1), out port);
        }

        internal static List<RemoteNetInterfaceInfo> ParseInterfaces(string netDevOut, string ipBrOut, Dictionary<string, (long Rx, long Tx)>? prevBytes, double elapsedSec, out Dictionary<string, (long Rx, long Tx)> currentBytes)
        {
            var dict = new Dictionary<string, RemoteNetInterfaceInfo>(StringComparer.OrdinalIgnoreCase);
            currentBytes = new Dictionary<string, (long Rx, long Tx)>(StringComparer.OrdinalIgnoreCase);

            foreach (string raw in (ipBrOut ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
            {
                var p = raw.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (p.Length >= 2)
                {
                    string name = p[0].Split('@')[0];
                    dict[name] = new RemoteNetInterfaceInfo { Name = name, State = p[1], Addresses = p.Length >= 3 ? string.Join(", ", p, 2, p.Length - 2) : string.Empty };
                }
            }

            foreach (string raw in (netDevOut ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
            {
                int col = raw.IndexOf(':');
                if (col <= 0) continue;
                string name = raw.Substring(0, col).Trim();
                var nums = raw.Substring(col + 1).Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (nums.Length < 10) continue;
                long.TryParse(nums[0], out long rx); long.TryParse(nums[8], out long tx);
                currentBytes[name] = (rx, tx);
                if (!dict.TryGetValue(name, out var info)) { info = new RemoteNetInterfaceInfo { Name = name, State = "UP" }; dict[name] = info; }
                info.RxBytes = rx; info.TxBytes = tx;
                if (prevBytes != null && prevBytes.TryGetValue(name, out var prev) && elapsedSec > 0.1)
                {
                    info.RxBps = (long)(Math.Max(0, rx - prev.Rx) / elapsedSec);
                    info.TxBps = (long)(Math.Max(0, tx - prev.Tx) / elapsedSec);
                }
            }
            return new List<RemoteNetInterfaceInfo>(dict.Values);
        }

        internal static List<BlockLogEntry> ParseJsonLogs(string jsonLines)
        {
            var list = new List<BlockLogEntry>();
            if (string.IsNullOrWhiteSpace(jsonLines)) return list;
            foreach (string raw in jsonLines.Replace("\r\n", "\n").Split('\n'))
            {
                string t = raw.Trim();
                if (!t.StartsWith("{")) continue;
                var item = Utils.DeserializeJson<BlockLogEntry?>(t, null);
                if (item != null) list.Add(item);
            }
            return list;
        }
    }
}
