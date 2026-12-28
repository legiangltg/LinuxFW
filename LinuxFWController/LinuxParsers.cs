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

                double cpuPct = 0;
                long memBytes = 0;
                bool hasStats = false;
                int userIdx = 2;
                if (parts.Length >= 6
                    && parts[2].IndexOf('.') >= 0
                    && double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out double parsedCpu)
                    && long.TryParse(parts[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedRssKb))
                {
                    cpuPct = Math.Max(0, parsedCpu);
                    memBytes = Math.Max(0, parsedRssKb) * 1024L;
                    hasStats = true;
                    userIdx = 4;
                }

                string user = parts[userIdx];
                string colUnit = parts.Length > userIdx + 1 ? parts[userIdx + 1] : string.Empty;
                string unit = colUnit.EndsWith(".service", StringComparison.OrdinalIgnoreCase) ? colUnit : string.Empty;
                int cmdIdx = (unit.Length > 0 || colUnit == "-") ? userIdx + 2 : userIdx + 1;
                string cmd = parts.Length > cmdIdx ? string.Join(" ", parts, cmdIdx, parts.Length - cmdIdx) : string.Empty;
                exeMap.TryGetValue(pid, out string? exePath);
                if (string.IsNullOrEmpty(exePath) && cmd.Length > 0)
                    exePath = cmd.Split(' ')[0];

                map[pid] = new RemoteProcessMeta
                {
                    Pid = pid,
                    ParentPid = ppid,
                    User = user,
                    UnitName = unit,
                    ExePath = exePath ?? string.Empty,
                    CommandLine = cmd,
                    CpuPercent = cpuPct,
                    MemoryBytes = memBytes,
                    HasResourceStats = hasStats
                };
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
                    CommandLine = pm?.CommandLine ?? string.Empty,
                    CpuPercent = pm?.CpuPercent ?? 0,
                    MemoryBytes = pm?.MemoryBytes ?? 0,
                    HasResourceStats = pm?.HasResourceStats ?? false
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

        internal static void ParseHostSysStat(
            string sysStatOut,
            ref long prevTotal,
            ref long prevIdle,
            out double cpuPercent,
            out long memTotalBytes,
            out long memUsedBytes)
        {
            cpuPercent = 0;
            memTotalBytes = 0;
            memUsedBytes = 0;
            long memTotalKb = 0, memAvailKb = -1, memFreeKb = -1;

            foreach (string raw in (sysStatOut ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                if (line.StartsWith("cpu ", StringComparison.Ordinal))
                {
                    var p = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (p.Length >= 5)
                    {
                        long total = 0;
                        for (int i = 1; i < p.Length; i++)
                        {
                            if (long.TryParse(p[i], NumberStyles.Integer, CultureInfo.InvariantCulture, out long v))
                                total += v;
                        }
                        long.TryParse(p[4], NumberStyles.Integer, CultureInfo.InvariantCulture, out long idle);
                        long iowait = 0;
                        if (p.Length >= 6) long.TryParse(p[5], NumberStyles.Integer, CultureInfo.InvariantCulture, out iowait);
                        long idleAll = idle + iowait;

                        if (prevTotal > 0 && total > prevTotal)
                        {
                            long dTotal = total - prevTotal;
                            long dIdle = Math.Max(0, idleAll - prevIdle);
                            cpuPercent = Math.Max(0.0, Math.Min(100.0, (1.0 - (double)dIdle / dTotal) * 100.0));
                        }
                        else if (total > 0)
                        {
                            cpuPercent = Math.Max(0.0, Math.Min(100.0, (1.0 - (double)idleAll / total) * 100.0));
                        }
                        prevTotal = total;
                        prevIdle = idleAll;
                    }
                }
                else if (line.StartsWith("MemTotal:", StringComparison.OrdinalIgnoreCase))
                {
                    var p = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (p.Length >= 2) long.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out memTotalKb);
                }
                else if (line.StartsWith("MemAvailable:", StringComparison.OrdinalIgnoreCase))
                {
                    var p = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (p.Length >= 2) long.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out memAvailKb);
                }
                else if (line.StartsWith("MemFree:", StringComparison.OrdinalIgnoreCase))
                {
                    var p = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (p.Length >= 2) long.TryParse(p[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out memFreeKb);
                }
            }

            if (memTotalKb > 0)
            {
                long freeKb = memAvailKb >= 0 ? memAvailKb : (memFreeKb >= 0 ? memFreeKb : memTotalKb);
                memTotalBytes = memTotalKb * 1024L;
                memUsedBytes = Math.Max(0L, (memTotalKb - freeKb) * 1024L);
            }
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
