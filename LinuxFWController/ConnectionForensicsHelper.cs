using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;

namespace LinuxFWController
{
    internal sealed class BinaryTrustInfo
    {
        public string ExePath { get; set; } = string.Empty;
        public string Sha256 { get; set; } = string.Empty;
        public string VerifyState { get; set; } = "Custom"; // Signed | Tampered | Custom
        public string PackageName { get; set; } = string.Empty;

        public string FormatColumnText(string? expectedSha256 = null)
        {
            if (!string.IsNullOrWhiteSpace(expectedSha256) && !string.IsNullOrWhiteSpace(Sha256)
                && !string.Equals(expectedSha256!.Trim(), Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return Utils.T("TAMPERED (HashGuard Mismatch)", "SAI HASH (HashGuard!)");
            }
            if (string.Equals(VerifyState, "Tampered", StringComparison.OrdinalIgnoreCase))
                return string.IsNullOrEmpty(PackageName)
                    ? Utils.T("MODIFIED (Pkg Mismatch)", "BỊ SỬA ĐỔI (Sai gói)")
                    : Utils.T($"MODIFIED ({PackageName})", $"BỊ SỬA ĐỔI ({PackageName})");
            if (string.Equals(VerifyState, "Signed", StringComparison.OrdinalIgnoreCase))
                return string.IsNullOrEmpty(PackageName)
                    ? Utils.T("Verified (OS Pkg)", "Hợp lệ (Gói OS)")
                    : Utils.T($"Verified ({PackageName})", $"Hợp lệ ({PackageName})");
            string shortHash = Sha256.Length >= 10 ? Sha256.Substring(0, 10) : Sha256;
            return string.IsNullOrEmpty(shortHash)
                ? Utils.T("Unsigned / Unknown", "Không chữ ký")
                : Utils.T($"Unsigned [{shortHash}]", $"Tự cài / Không gói [{shortHash}]");
        }
    }

    internal static class ConnectionForensicsHelper
    {
        internal static bool ShouldResolveIp(string? ipText)
        {
            if (string.IsNullOrWhiteSpace(ipText)) return false;
            string clean = ipText!.Trim();
            int pct = clean.IndexOf('%');
            if (pct > 0) clean = clean.Substring(0, pct);
            if (!IPAddress.TryParse(clean, out var ip)) return false;
            if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || IPAddress.IsLoopback(ip)) return false;
            if (ip.IsIPv6Multicast || ip.IsIPv6LinkLocal) return false;
            return true;
        }

        internal static string BuildGetentHostsCommand(IEnumerable<string> ips)
        {
            var args = ips.Where(ShouldResolveIp).Distinct(StringComparer.OrdinalIgnoreCase).Take(40)
                .Select(NativeFirewallHelper.EscapeShArg).ToList();
            if (args.Count == 0) return string.Empty;
            return $"getent hosts {string.Join(" ", args)} 2>/dev/null || true";
        }

        internal static Dictionary<string, string> ParseGetentHostsOutput(string output)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in (output ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                var toks = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (toks.Length < 2) continue;
                if (!IPAddress.TryParse(toks[0], out var ip)) continue;
                string host = toks[1].Trim().TrimEnd('.');
                if (!string.IsNullOrEmpty(host) && !IPAddress.TryParse(host, out _))
                    map[ip.ToString()] = host;
            }
            return map;
        }

        internal static string BuildBinaryTrustInspectCommand(IEnumerable<string> exePaths)
        {
            var cleanPaths = exePaths
                .Where(p => !string.IsNullOrWhiteSpace(p) && p.StartsWith("/"))
                .Select(p => p.Trim())
                .Distinct(StringComparer.Ordinal)
                .Take(35)
                .ToList();
            if (cleanPaths.Count == 0) return string.Empty;

            var sb = new StringBuilder();
            sb.Append("has_dpkg=0; command -v dpkg-query >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1 && has_dpkg=1; ");
            sb.Append("has_rpm=0; [ \"$has_dpkg\" -eq 0 ] && command -v rpm >/dev/null 2>&1 && has_rpm=1; ");
            sb.Append("for p in");
            foreach (string p in cleanPaths) sb.Append(' ').Append(NativeFirewallHelper.EscapeShArg(p));
            sb.Append("; do ");
            sb.Append("[ -e \"$p\" ] || continue; ");
            sb.Append("h=$(sha256sum \"$p\" 2>/dev/null | cut -d' ' -f1); ");
            sb.Append("rp=$(readlink -f \"$p\" 2>/dev/null || printf '%s' \"$p\"); ");
            sb.Append("pkg=''; ver='Custom'; ");
            sb.Append("if [ \"$has_dpkg\" -eq 1 ]; then ");
            sb.Append("pkg=$(dpkg -S \"$p\" 2>/dev/null | head -n1 | cut -d: -f1); ");
            sb.Append("[ -z \"$pkg\" ] && [ \"$rp\" != \"$p\" ] && pkg=$(dpkg -S \"$rp\" 2>/dev/null | head -n1 | cut -d: -f1); ");
            sb.Append("if [ -n \"$pkg\" ]; then ");
            sb.Append("if dpkg -V \"$pkg\" 2>/dev/null | grep -E '^..5' | grep -Fq \"$rp\"; then ver='Tampered'; else ver='Signed'; fi; ");
            sb.Append("fi; ");
            sb.Append("elif [ \"$has_rpm\" -eq 1 ]; then ");
            sb.Append("pkg=$(rpm -qf \"$p\" 2>/dev/null | head -n1); ");
            sb.Append("[ -z \"$pkg\" ] && [ \"$rp\" != \"$p\" ] && pkg=$(rpm -qf \"$rp\" 2>/dev/null | head -n1); ");
            sb.Append("if [ -n \"$pkg\" ]; then ");
            sb.Append("if rpm -V --nomtime --nouser --nogroup \"$pkg\" 2>/dev/null | grep -E '^.{2}5' | grep -Fq \"$rp\"; then ver='Tampered'; else ver='Signed'; fi; ");
            sb.Append("fi; ");
            sb.Append("fi; ");
            sb.Append("printf 'SIG|%s|%s|%s|%s\\n' \"$p\" \"$h\" \"$ver\" \"$pkg\"; ");
            sb.Append("done");
            return sb.ToString();
        }

        internal static Dictionary<string, BinaryTrustInfo> ParseBinaryTrustOutput(string output)
        {
            var map = new Dictionary<string, BinaryTrustInfo>(StringComparer.Ordinal);
            foreach (string raw in (output ?? string.Empty).Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();
                if (!line.StartsWith("SIG|", StringComparison.Ordinal)) continue;
                var cols = line.Split('|');
                if (cols.Length < 5) continue;
                string path = cols[1].Trim();
                if (string.IsNullOrEmpty(path)) continue;
                map[path] = new BinaryTrustInfo
                {
                    ExePath = path,
                    Sha256 = cols[2].Trim(),
                    VerifyState = string.IsNullOrEmpty(cols[3].Trim()) ? "Custom" : cols[3].Trim(),
                    PackageName = cols[4].Trim()
                };
            }
            return map;
        }
    }
}
