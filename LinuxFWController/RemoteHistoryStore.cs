using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace LinuxFWController
{
    internal static class RemoteHistoryStore
    {
        private static readonly object FileLock = new();

        internal static int AppendUnique(string hostId, IEnumerable<BlockLogEntry> entries)
        {
            string path = AppPaths.GetHistoryFilePath(hostId);
            lock (FileLock)
            {
                var recentKeys = new HashSet<string>(StringComparer.Ordinal);
                if (File.Exists(path))
                {
                    try
                    {
                        foreach (string line in File.ReadLines(path, Encoding.UTF8).Reverse().Take(500))
                        {
                            var ex = Utils.DeserializeJson<BlockLogEntry?>(line, null);
                            if (ex != null) recentKeys.Add(MakeKey(ex));
                        }
                    }
                    catch { }
                }
                int added = 0;
                var sb = new StringBuilder();
                foreach (var e in entries)
                {
                    string k = MakeKey(e);
                    if (recentKeys.Add(k))
                    {
                        sb.AppendLine(Utils.SerializeJson(e).Replace("\r", "").Replace("\n", ""));
                        added++;
                    }
                }
                if (added > 0) File.AppendAllText(path, sb.ToString(), Encoding.UTF8);
                return added;
            }
        }

        private static string MakeKey(BlockLogEntry e) => $"{e.TimestampUtc:yyyyMMddHHmmss}|{e.Direction}|{e.Protocol}|{e.RemoteIP}:{e.RemotePort}|{e.LocalPort}|{e.ExePath}";

        internal static long GetFileSizeBytes(string hostId)
        {
            string p = AppPaths.GetHistoryFilePath(hostId);
            return File.Exists(p) ? new FileInfo(p).Length : 0L;
        }

        internal static HistoryDayInfo[] GetAvailableDays(string hostId, out int totalAll)
        {
            totalAll = 0;
            string p = AppPaths.GetHistoryFilePath(hostId);
            if (!File.Exists(p)) return Array.Empty<HistoryDayInfo>();
            var counts = new Dictionary<string, int>(StringComparer.Ordinal);
            lock (FileLock)
            {
                foreach (string line in File.ReadLines(p, Encoding.UTF8))
                {
                    var e = Utils.DeserializeJson<BlockLogEntry?>(line, null);
                    if (e == null) continue;
                    string d = e.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd");
                    counts.TryGetValue(d, out int c);
                    counts[d] = c + 1;
                    totalAll++;
                }
            }
            return counts.OrderByDescending(k => k.Key).Select(k => new HistoryDayInfo { Date = k.Key, Count = k.Value }).ToArray();
        }

        internal static BlockLogEntry[] ReadDayPage(string hostId, string dayStr, int offset, int limit, out int dayTotal)
        {
            dayTotal = 0;
            string p = AppPaths.GetHistoryFilePath(hostId);
            if (!File.Exists(p)) return Array.Empty<BlockLogEntry>();
            var matches = new List<BlockLogEntry>();
            lock (FileLock)
            {
                foreach (string line in File.ReadLines(p, Encoding.UTF8))
                {
                    var e = Utils.DeserializeJson<BlockLogEntry?>(line, null);
                    if (e == null) continue;
                    if (string.Equals(e.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd"), dayStr, StringComparison.Ordinal))
                        matches.Add(e);
                }
            }
            matches.Sort((a, b) => DateTime.Compare(b.TimestampUtc, a.TimestampUtc));
            dayTotal = matches.Count;
            if (offset >= dayTotal || limit <= 0) return Array.Empty<BlockLogEntry>();
            int take = Math.Min(limit, dayTotal - offset);
            return matches.GetRange(offset, take).ToArray();
        }

        internal static int PruneOlderThanDays(string hostId, int keepDays)
        {
            if (keepDays <= 0) return 0;
            string p = AppPaths.GetHistoryFilePath(hostId);
            if (!File.Exists(p)) return 0;
            DateTime cutoff = DateTime.UtcNow.AddDays(-keepDays);
            int removed = 0;
            lock (FileLock)
            {
                var keep = new List<string>();
                foreach (string line in File.ReadLines(p, Encoding.UTF8))
                {
                    var e = Utils.DeserializeJson<BlockLogEntry?>(line, null);
                    if (e != null && e.TimestampUtc < cutoff) removed++;
                    else keep.Add(line);
                }
                if (removed > 0) File.WriteAllLines(p, keep, Encoding.UTF8);
            }
            return removed;
        }

        internal static void DeleteByIds(string hostId, HashSet<string> ids)
        {
            if (ids.Count == 0) return;
            string p = AppPaths.GetHistoryFilePath(hostId);
            if (!File.Exists(p)) return;
            lock (FileLock)
            {
                var keep = new List<string>();
                foreach (string line in File.ReadLines(p, Encoding.UTF8))
                {
                    var e = Utils.DeserializeJson<BlockLogEntry?>(line, null);
                    if (e != null && ids.Contains(e.Id)) continue;
                    keep.Add(line);
                }
                File.WriteAllLines(p, keep, Encoding.UTF8);
            }
        }

        internal static void ClearAll(string hostId)
        {
            string p = AppPaths.GetHistoryFilePath(hostId);
            lock (FileLock) { if (File.Exists(p)) File.Delete(p); }
        }
    }
}
