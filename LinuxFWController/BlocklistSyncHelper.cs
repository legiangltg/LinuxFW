using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

namespace LinuxFWController
{
    internal static class BlocklistSyncHelper
    {
        private const string MarkerStart = "# >>> LINUXFW-BLOCKLIST-START >>>";
        private const string MarkerEnd = "# <<< LINUXFW-BLOCKLIST-END <<<";
        private const string CustomMarker = "# --- Custom Blocked Domains ---";
        internal const string DefaultMalwarePorts = "23,135,137,138,139,445,1900,4444,31337";

        private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(25) };

        internal static string ReadBuiltInDefaultHosts()
        {
            string p = Path.Combine(AppPaths.BundledDistPath, "default-hosts.txt");
            return File.Exists(p) ? File.ReadAllText(p, Encoding.UTF8) : string.Empty;
        }

        internal static string EnsureDefaultHostsCache(bool forceReset = false)
        {
            string cur = (!forceReset && File.Exists(AppPaths.HostsBlocklistCachePath))
                ? File.ReadAllText(AppPaths.HostsBlocklistCachePath, Encoding.UTF8)
                : string.Empty;
            if (!forceReset && ParseDomainEntries(cur).Count > 0)
                return cur;

            string builtIn = ReadBuiltInDefaultHosts();
            if (!string.IsNullOrWhiteSpace(builtIn))
            {
                File.WriteAllText(AppPaths.HostsBlocklistCachePath, builtIn, Encoding.UTF8);
                return builtIn;
            }
            return cur;
        }

        internal static void EnsureDefaultFeeds(List<BlocklistSubscription> subs)
        {
            void AddIfMissing(string name, string url, bool isDomains)
            {
                if (!subs.Exists(s => string.Equals(s.Url, url, StringComparison.OrdinalIgnoreCase)))
                    subs.Add(new BlocklistSubscription { Name = name, Url = url, IsDomains = isDomains, Enabled = true });
            }
            AddIfMissing("StevenBlack Unified Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", true);
            AddIfMissing("Spamhaus DROP (IPv4 CIDR)", "https://www.spamhaus.org/drop/drop.txt", false);
        }

        internal static async Task<string> DownloadTextAsync(string url)
        {
            if (!Uri.TryCreate((url ?? string.Empty).Trim(), UriKind.Absolute, out Uri? uri)
                || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                throw new InvalidOperationException(Utils.T("Only http:// and https:// feed URLs are allowed.", "Chỉ hỗ trợ URL nguồn bắt đầu bằng http:// hoặc https://."));
            return await Http.GetStringAsync(uri).ConfigureAwait(false);
        }

        internal static string ExtractCustomBlockSection(string remoteEtcHosts)
        {
            string body = remoteEtcHosts ?? string.Empty;
            int sIdx = body.IndexOf(MarkerStart, StringComparison.Ordinal);
            if (sIdx < 0) return string.Empty;
            int contentStart = sIdx + MarkerStart.Length;
            int eIdx = body.IndexOf(MarkerEnd, contentStart, StringComparison.Ordinal);
            if (eIdx < 0) return string.Empty;
            return body.Substring(contentStart, eIdx - contentStart).Trim();
        }

        internal static List<(int LineIndex, string TargetIp, string Domain)> ParseDomainEntries(string hostsText)
        {
            var list = new List<(int LineIndex, string TargetIp, string Domain)>();
            using var sr = new StringReader(hostsText ?? string.Empty);
            string? line;
            int lineIdx = 0;
            while ((line = sr.ReadLine()) != null)
            {
                int hash = line.IndexOf('#');
                string clean = (hash >= 0 ? line.Substring(0, hash) : line).Trim();
                if (clean.Length > 0)
                {
                    var p = clean.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (p.Length >= 2)
                        list.Add((lineIdx, p[0], p[1]));
                    else if (p.Length == 1)
                        list.Add((lineIdx, "0.0.0.0", p[0]));
                }
                lineIdx++;
            }
            return list;
        }

        internal static bool ContainsDomain(string hostsText, string domain)
        {
            foreach (var entry in ParseDomainEntries(hostsText))
            {
                if (string.Equals(entry.Domain, domain, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        internal static string NormalizeDomainInput(string input, out string domainName)
        {
            string trimmed = (input ?? string.Empty).Trim();
            string[] tokens = trimmed.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length >= 2)
            {
                domainName = tokens[1];
                return $"{tokens[0]} {tokens[1]}";
            }
            string host = tokens.Length == 1 ? tokens[0] : string.Empty;
            if (Uri.TryCreate(host, UriKind.Absolute, out Uri? uri) && !string.IsNullOrEmpty(uri.Host))
                host = uri.Host;
            domainName = host;
            return string.IsNullOrEmpty(host) ? string.Empty : $"0.0.0.0 {host}";
        }

        internal static string AddDomainLine(string hostsText, string input, out bool alreadyPresent, out string domainName)
        {
            string entryLine = NormalizeDomainInput(input, out domainName);
            alreadyPresent = false;
            if (string.IsNullOrEmpty(entryLine) || string.IsNullOrEmpty(domainName))
                return hostsText ?? string.Empty;

            if (ContainsDomain(hostsText, domainName))
            {
                alreadyPresent = true;
                return hostsText ?? string.Empty;
            }

            string current = hostsText ?? string.Empty;
            string nl = current.Contains("\r\n") ? "\r\n" : "\n";
            int markerIdx = current.IndexOf(CustomMarker, StringComparison.Ordinal);
            if (markerIdx >= 0)
            {
                int insertAt = markerIdx + CustomMarker.Length;
                if (insertAt + 2 <= current.Length && current.Substring(insertAt, 2) == "\r\n") insertAt += 2;
                else if (insertAt + 1 <= current.Length && current[insertAt] == '\n') insertAt += 1;
                return current.Insert(insertAt, entryLine + nl);
            }
            return string.IsNullOrWhiteSpace(current)
                ? CustomMarker + nl + entryLine + nl
                : CustomMarker + nl + entryLine + nl + nl + current;
        }

        internal static bool TryParseCustomIpsText(string text, out string normalized)
        {
            normalized = string.Empty;
            if (string.IsNullOrWhiteSpace(text))
                return true;

            var parts = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var rawLine in text.Split(new[] { '\r', '\n', ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string line = rawLine.Trim();
                int commentIdx = line.IndexOf('#');
                if (commentIdx >= 0) line = line.Substring(0, commentIdx).Trim();
                if (line.Length == 0) continue;

                string ipCheck = line.Contains("/") ? line.Substring(0, line.IndexOf('/')) : line;
                if (!IPAddress.TryParse(ipCheck.Trim(), out _))
                    return false;
                if (line.Contains("/"))
                {
                    var sp = line.Split('/');
                    if (sp.Length != 2 || !int.TryParse(sp[1].Trim(), out int bits) || bits < 0 || bits > 128)
                        return false;
                }
                if (seen.Add(line)) parts.Add(line);
            }
            normalized = string.Join(",", parts);
            return true;
        }

        internal static bool TryNormalizePortsText(string text, out string normalized)
        {
            normalized = string.Empty;
            if (string.IsNullOrWhiteSpace(text)) return true;
            if (!PortRuleHelper.IsValidPortSpec(text, allowStar: false)) return false;
            var list = new List<string>();
            foreach (string raw in text.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = raw.Trim().Replace(':', '-');
                if (t.Length > 0 && !list.Contains(t)) list.Add(t);
            }
            normalized = string.Join(",", list);
            return true;
        }

        internal static string MergeDownloadedHostsText(string existingText, string downloadedText, string label, out int addedCount)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var e in ParseDomainEntries(existingText))
                seen.Add(e.Domain);

            var sb = new StringBuilder();
            addedCount = 0;
            using (var sr = new StringReader(downloadedText ?? string.Empty))
            {
                string? l;
                while ((l = sr.ReadLine()) != null)
                {
                    int hash = l.IndexOf('#');
                    string clean = (hash >= 0 ? l.Substring(0, hash) : l).Trim();
                    if (clean.Length == 0) continue;
                    var p = clean.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    string domain = (p.Length >= 2) ? p[1] : p[0];
                    if (domain.Length == 0 || domain.StartsWith("!", StringComparison.Ordinal) || domain.Contains("/")
                        || string.Equals(domain, "localhost", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(domain, "0.0.0.0", StringComparison.Ordinal)
                        || string.Equals(domain, "127.0.0.1", StringComparison.Ordinal))
                        continue;
                    if (seen.Add(domain))
                    {
                        sb.Append("0.0.0.0 ").Append(domain).Append("\n");
                        addedCount++;
                    }
                }
            }

            if (addedCount == 0) return existingText ?? string.Empty;
            string cur = (existingText ?? string.Empty).TrimEnd();
            string header = $"# Imported from {label}";
            return string.IsNullOrEmpty(cur) ? $"{header}\n{sb}" : $"{cur}\n{header}\n{sb}";
        }

        internal static string MergeDownloadedIpsText(string existingIps, string downloadedText, out int addedCount)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ordered = new List<string>();
            foreach (string tok in (existingIps ?? string.Empty).Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = tok.Trim();
                if (t.Length > 0 && seen.Add(t)) ordered.Add(t);
            }

            addedCount = 0;
            using (var sr = new StringReader(downloadedText ?? string.Empty))
            {
                string? l;
                while ((l = sr.ReadLine()) != null)
                {
                    string c = l.Trim();
                    int semi = c.IndexOf(';'); if (semi >= 0) c = c.Substring(0, semi).Trim();
                    int hash = c.IndexOf('#'); if (hash >= 0) c = c.Substring(0, hash).Trim();
                    if (c.Length == 0) continue;

                    string tok = c.Split(new[] { ' ', '\t', ',' }, StringSplitOptions.RemoveEmptyEntries)[0];
                    string ipCheck = tok.Contains("/") ? tok.Substring(0, tok.IndexOf('/')) : tok;
                    if (IPAddress.TryParse(ipCheck, out _) && seen.Add(tok))
                    {
                        ordered.Add(tok);
                        addedCount++;
                    }
                }
            }
            return string.Join(",", ordered);
        }

        internal static List<string> ParseCidrs(string zoneText)
        {
            var outList = new List<string>();
            using var sr = new StringReader(zoneText ?? string.Empty);
            string? l;
            while ((l = sr.ReadLine()) != null)
            {
                string t = l.Trim();
                if (t.Length == 0 || t.StartsWith("#", StringComparison.Ordinal)) continue;
                int slash = t.IndexOf('/');
                if (slash > 0 && IPAddress.TryParse(t.Substring(0, slash), out _))
                    outList.Add(t);
            }
            return outList;
        }

        internal static string SpliceIntoRemoteEtcHosts(string currentEtcHosts, string customBlockSection, bool enabled = true)
        {
            string body = currentEtcHosts ?? string.Empty;
            int sIdx = body.IndexOf(MarkerStart, StringComparison.Ordinal);
            int eIdx = (sIdx >= 0) ? body.IndexOf(MarkerEnd, sIdx, StringComparison.Ordinal) : -1;
            if (sIdx >= 0 && eIdx > sIdx)
            {
                body = (body.Substring(0, sIdx) + body.Substring(eIdx + MarkerEnd.Length)).TrimEnd();
            }

            if (!enabled || string.IsNullOrWhiteSpace(customBlockSection))
                return body.TrimEnd() + "\n";

            string clean = customBlockSection.Replace("\r\n", "\n").Trim();
            return body.TrimEnd() + "\n\n" + MarkerStart + "\n" + clean + "\n" + MarkerEnd + "\n";
        }
    }
}
