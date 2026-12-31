using DarkModeForms;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Windows.Forms;

namespace LinuxFWController
{
    internal enum SortColumnKind { Text = 0, Numeric = 1, IpAddress = 2, DateTime = 3, ByteSize = 4 }

    internal static class Utils
    {
        private static readonly JsonSerializerOptions JsonOpts = new()
        {
            WriteIndented = true,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            PropertyNameCaseInsensitive = true
        };

        internal static string ActiveLanguage { get; set; } = "auto";

        internal static bool IsVietnameseUi
        {
            get
            {
                if (string.Equals(ActiveLanguage, "vi", StringComparison.OrdinalIgnoreCase)) return true;
                if (string.Equals(ActiveLanguage, "en", StringComparison.OrdinalIgnoreCase)) return false;
                return CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("vi", StringComparison.OrdinalIgnoreCase);
            }
        }

        internal static string T(string en, string vi) => IsVietnameseUi ? vi : en;

        internal static bool IsDarkModeActive(AppConfig cfg)
        {
            if (string.Equals(cfg.UiTheme, "dark", StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(cfg.UiTheme, "light", StringComparison.OrdinalIgnoreCase)) return false;
            try
            {
                using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
                if (key?.GetValue("AppsUseLightTheme") is int i) return i == 0;
            }
            catch { }
            return false;
        }

        internal static void ApplyTheme(Form form, AppConfig cfg, params ListView[] lists)
        {
            if (IsDarkModeActive(cfg))
            {
                _ = new DarkModeCS(form, false) { ColorMode = DarkModeCS.DisplayMode.DarkMode };
                foreach (var lv in lists)
                    if (lv != null) _ = new pylorak.Windows.WmPaintFilter(lv);
            }
        }

        internal static Color GetBlockedRowBackColor(bool dark) => dark ? Color.FromArgb(68, 28, 28) : Color.FromArgb(255, 232, 232);
        internal static Color GetLimitRowBackColor(bool dark) => dark ? Color.FromArgb(70, 58, 20) : Color.FromArgb(255, 248, 210);
        internal static Color GetDisabledRowBackColor(bool dark) => dark ? Color.FromArgb(46, 46, 46) : Color.FromArgb(234, 234, 234);
        internal static Color GetMutedForeColor(bool dark) => dark ? Color.Silver : Color.DimGray;

        internal static FlowLayoutPanel CreateLegendStrip(bool dark, params (Color Swatch, string Label)[] items)
        {
            var pnl = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0), Padding = new Padding(0) };
            Color borderColor = dark ? Color.Gray : Color.DimGray;
            foreach (var (swatch, text) in items)
            {
                var box = new Panel { Size = new Size(12, 12), Margin = new Padding(0, 3, 4, 0) };
                Color sw = swatch;
                box.Paint += (_, pe) =>
                {
                    using var brush = new SolidBrush(sw);
                    using var pen = new Pen(borderColor);
                    pe.Graphics.FillRectangle(brush, 0, 0, box.Width - 1, box.Height - 1);
                    pe.Graphics.DrawRectangle(pen, 0, 0, box.Width - 1, box.Height - 1);
                };
                pnl.Controls.Add(box);
                pnl.Controls.Add(new Label { Text = text, AutoSize = true, Margin = new Padding(0, 1, 14, 0) });
            }
            return pnl;
        }

        internal static void SetDoubleBuffering(Control control, bool enable)
        {
            try
            {
                control.GetType().GetProperty("DoubleBuffered", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)?.SetValue(control, enable, null);
            }
            catch { }
        }

        internal static string ProtectSecret(string plain)
        {
            if (string.IsNullOrEmpty(plain)) return string.Empty;
            byte[] prot = ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), Encoding.ASCII.GetBytes("LinuxFWCtrlV1"), DataProtectionScope.CurrentUser);
            return "DPAPI:" + Convert.ToBase64String(prot);
        }

        internal static string UnprotectSecret(string stored)
        {
            if (string.IsNullOrEmpty(stored)) return string.Empty;
            try
            {
                if (stored.StartsWith("DPAPI:", StringComparison.Ordinal))
                    return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(stored.Substring(6)), Encoding.ASCII.GetBytes("LinuxFWCtrlV1"), DataProtectionScope.CurrentUser));
                return Encoding.UTF8.GetString(Convert.FromBase64String(stored));
            }
            catch { return string.Empty; }
        }

        internal static T DeepClone<T>(T obj) => JsonSerializer.Deserialize<T>(JsonSerializer.Serialize(obj, JsonOpts), JsonOpts)!;
        internal static string SerializeJson<T>(T obj) => JsonSerializer.Serialize(obj, JsonOpts);
        internal static T DeserializeJson<T>(string json, T fallback)
        {
            try { return JsonSerializer.Deserialize<T>(json, JsonOpts) ?? fallback; } catch { return fallback; }
        }

        internal static RemoteNetworkKind ClassifyIp(string ipText)
        {
            if (string.IsNullOrWhiteSpace(ipText) || ipText == "*" || ipText.StartsWith("Anywhere", StringComparison.OrdinalIgnoreCase))
                return RemoteNetworkKind.None;
            string clean = ipText.Trim();
            int slash = clean.IndexOf('/');
            if (slash > 0) clean = clean.Substring(0, slash);
            if (!IPAddress.TryParse(clean, out IPAddress? addr)) return RemoteNetworkKind.None;
            if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
            if (addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any)) return RemoteNetworkKind.None;
            if (IPAddress.IsLoopback(addr)) return RemoteNetworkKind.Loopback;

            byte[] b = addr.GetAddressBytes();
            if (addr.AddressFamily == AddressFamily.InterNetwork)
            {
                if (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)
                    || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                    || (b[0] & 0xF0) == 0xE0 || b[0] == 0)
                    return RemoteNetworkKind.Local;
                return RemoteNetworkKind.Internet;
            }
            if (addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal || addr.IsIPv6Multicast || (b.Length == 16 && (b[0] & 0xFE) == 0xFC))
                return RemoteNetworkKind.Local;
            return RemoteNetworkKind.Internet;
        }

        internal static string FormatNetworkKind(RemoteNetworkKind kind) => kind switch
        {
            RemoteNetworkKind.Loopback => "Loopback",
            RemoteNetworkKind.Local => "Local",
            RemoteNetworkKind.Internet => "Internet",
            _ => string.Empty
        };

        internal static bool IsLanAddressSpec(string? addrSpec)
        {
            if (string.IsNullOrWhiteSpace(addrSpec)) return false;
            foreach (string raw in addrSpec.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string tok = raw.Trim();
                if (tok.Length == 0 || tok == "*") continue;
                if (tok.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase) || tok.Equals("LAN", StringComparison.OrdinalIgnoreCase))
                    return true;
                if (ClassifyIp(tok) == RemoteNetworkKind.Local)
                    return true;
            }
            return false;
        }

        internal static bool IsIPv6Address(string? addr)
        {
            if (string.IsNullOrWhiteSpace(addr)) return false;
            string clean = addr!.Trim().Trim('[', ']');
            int slash = clean.IndexOf('/');
            if (slash > 0) clean = clean.Substring(0, slash);
            int pct = clean.IndexOf('%');
            if (pct > 0) clean = clean.Substring(0, pct);
            if (clean == "::") return true;
            return IPAddress.TryParse(clean, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6;
        }

        internal static string FormatDockerPortDisplay(DockerPortBinding d)
        {
            if (d.HostPort <= 0) return "(none published)";
            if (IsIPv6Address(d.HostIP))
            {
                string cleanHost = (d.HostIP ?? "::").Trim().Trim('[', ']');
                return $"[IPv6] [{cleanHost}]:{d.HostPort} -> {d.ContainerPort}";
            }
            string v4Host = string.IsNullOrWhiteSpace(d.HostIP) ? "0.0.0.0" : d.HostIP.Trim();
            return $"[IPv4] {v4Host}:{d.HostPort} -> {d.ContainerPort}";
        }

        internal static string FormatDockerProtoDisplay(DockerPortBinding d)
        {
            if (d.HostPort <= 0) return d.Protocol;
            return $"{d.Protocol} ({(IsIPv6Address(d.HostIP) ? "IPv6" : "IPv4")})";
        }

        internal static string DescribeRuleIpFamily(string? remoteAddresses, string? subjectKind = "Global")
        {
            string raw = (remoteAddresses ?? string.Empty).Trim();
            if (raw.Length == 0 || raw == "*" || string.Equals(raw, "any", StringComparison.OrdinalIgnoreCase) || string.Equals(raw, "Anywhere", StringComparison.OrdinalIgnoreCase))
                return "IPv4+IPv6";

            bool hasV4 = false, hasV6 = false;
            bool isGlobal = string.Equals(subjectKind, "Global", StringComparison.OrdinalIgnoreCase);
            foreach (string part in raw.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = part.Trim();
                if (t.Length == 0) continue;
                if (t == "*" || string.Equals(t, "any", StringComparison.OrdinalIgnoreCase) || string.Equals(t, "Anywhere", StringComparison.OrdinalIgnoreCase))
                    return "IPv4+IPv6";
                if (string.Equals(t, "LocalSubnet", StringComparison.OrdinalIgnoreCase) || string.Equals(t, "LAN", StringComparison.OrdinalIgnoreCase))
                {
                    hasV4 = true;
                    if (!isGlobal) hasV6 = true;
                    continue;
                }
                string clean = t.Trim('[', ']');
                int slash = clean.IndexOf('/');
                if (slash > 0) clean = clean.Substring(0, slash);
                int pct = clean.IndexOf('%');
                if (pct > 0) clean = clean.Substring(0, pct);
                if (IPAddress.TryParse(clean, out var ip))
                {
                    if (ip.AddressFamily == AddressFamily.InterNetworkV6) hasV6 = true;
                    else if (ip.AddressFamily == AddressFamily.InterNetwork) hasV4 = true;
                }
            }
            if (hasV4 && hasV6) return "IPv4+IPv6";
            if (hasV4) return "IPv4";
            if (hasV6) return "IPv6";
            return "IPv4+IPv6";
        }

        internal static string FormatByteCount(long bytes)
        {
            if (bytes <= 0) return "0 B";
            string[] u = { "B", "KB", "MB", "GB", "TB" };
            double val = bytes; int idx = 0;
            while (val >= 1024.0 && idx < u.Length - 1) { val /= 1024.0; idx++; }
            return idx == 0 ? $"{bytes} B" : string.Format(CultureInfo.InvariantCulture, "{0:0.0} {1}", val, u[idx]);
        }

        internal static string FormatByteRate(long bps) => bps <= 0 ? "-" : $"{FormatByteCount(bps)}/s";

        internal static bool TryParseFormattedBytes(string text, out long bytes)
        {
            bytes = 0;
            if (string.IsNullOrWhiteSpace(text) || text.Trim() == "-") return false;
            string t = text.Trim();
            if (t.Contains("/"))
            {
                var parts = t.Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 2 && !t.EndsWith("/s", StringComparison.OrdinalIgnoreCase))
                {
                    TryParseFormattedBytes(parts[0], out long a);
                    TryParseFormattedBytes(parts[1], out long b);
                    bytes = a + b;
                    return true;
                }
            }
            if (t.EndsWith("/s", StringComparison.OrdinalIgnoreCase)) t = t.Substring(0, t.Length - 2).Trim();
            long mult = 1;
            if (t.EndsWith("GB", StringComparison.OrdinalIgnoreCase)) { mult = 1073741824L; t = t.Substring(0, t.Length - 2).Trim(); }
            else if (t.EndsWith("MB", StringComparison.OrdinalIgnoreCase)) { mult = 1048576L; t = t.Substring(0, t.Length - 2).Trim(); }
            else if (t.EndsWith("KB", StringComparison.OrdinalIgnoreCase)) { mult = 1024L; t = t.Substring(0, t.Length - 2).Trim(); }
            else if (t.EndsWith("B", StringComparison.OrdinalIgnoreCase)) { t = t.Substring(0, t.Length - 1).Trim(); }
            else return false;
            if (double.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out double v)) { bytes = (long)Math.Round(v * mult); return true; }
            return false;
        }

        [DllImport("shell32.dll")]
        private static extern int SHQueryUserNotificationState(out int pquns);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);

        internal static void SetPlaceholder(TextBox tb, string placeholder)
        {
            if (tb == null) return;
            void Apply() { try { if (tb.IsHandleCreated && !tb.IsDisposed) SendMessage(tb.Handle, 0x1501, (IntPtr)1, placeholder); } catch { } }
            if (tb.IsHandleCreated) Apply();
            else tb.HandleCreated += (_, _) => Apply();
        }

        internal static bool IsUserInFullscreenOrBusy()
        {
            // Only suppress during true Direct3D fullscreen games (3) or presentation mode (4),
            // not QUNS_BUSY (2) or QUNS_APP (7) which Windows 10/11 triggers for ordinary windows/RDP.
            try { if (SHQueryUserNotificationState(out int st) == 0) return st == 3 || st == 4; } catch { }
            return false;
        }

        internal static void LogError(string context, Exception ex)
        {
            try { File.AppendAllText(Path.Combine(AppPaths.LogsPath, "linuxfw-controller.log"), $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {context}: {ex}{Environment.NewLine}", Encoding.UTF8); } catch { }
        }
    }

    internal static class ListViewSortHelper
    {
        public static void Attach(ListView lv, Func<int, SortColumnKind>? columnKindSelector = null)
        {
            int lastCol = -1; bool asc = true;
            lv.ColumnClick += (_, e) =>
            {
                asc = (e.Column == lastCol) ? !asc : true;
                lastCol = e.Column;
                var kind = columnKindSelector != null ? columnKindSelector(e.Column) : SortColumnKind.Text;
                lv.ListViewItemSorter = new SmartComparer(e.Column, asc, kind);
                lv.Sort();
            };
        }

        private sealed class SmartComparer : System.Collections.IComparer
        {
            private readonly int Col; private readonly bool Asc; private readonly SortColumnKind Kind;
            public SmartComparer(int c, bool a, SortColumnKind k) { Col = c; Asc = a; Kind = k; }
            public int Compare(object? x, object? y)
            {
                if (x is not ListViewItem lx || y is not ListViewItem ly) return 0;
                string a = Col < lx.SubItems.Count ? lx.SubItems[Col].Text : string.Empty;
                string b = Col < ly.SubItems.Count ? ly.SubItems[Col].Text : string.Empty;
                int cmp = Kind switch
                {
                    SortColumnKind.Numeric => CompareNum(a, b),
                    SortColumnKind.IpAddress => CompareIp(a, b),
                    SortColumnKind.ByteSize => CompareBytes(a, b),
                    SortColumnKind.DateTime => DateTime.TryParse(a, out var da) && DateTime.TryParse(b, out var db) ? DateTime.Compare(da, db) : string.Compare(a, b, StringComparison.OrdinalIgnoreCase),
                    _ => string.Compare(a, b, StringComparison.CurrentCultureIgnoreCase)
                };
                return Asc ? cmp : -cmp;
            }
            private static int CompareNum(string a, string b)
            {
                double.TryParse(a.Trim().TrimEnd('%'), NumberStyles.Float, CultureInfo.InvariantCulture, out double va);
                double.TryParse(b.Trim().TrimEnd('%'), NumberStyles.Float, CultureInfo.InvariantCulture, out double vb);
                return va.CompareTo(vb);
            }
            private static int CompareBytes(string a, string b)
            {
                Utils.TryParseFormattedBytes(a, out long va);
                Utils.TryParseFormattedBytes(b, out long vb);
                return va.CompareTo(vb);
            }
            private static int CompareIp(string a, string b)
            {
                string sa = a.Split('/')[0].Trim(); string sb = b.Split('/')[0].Trim();
                if (IPAddress.TryParse(sa, out var ia) && IPAddress.TryParse(sb, out var ib))
                {
                    byte[] ba = ia.GetAddressBytes(); byte[] bb = ib.GetAddressBytes();
                    if (ba.Length != bb.Length) return ba.Length.CompareTo(bb.Length);
                    for (int i = 0; i < ba.Length; ++i) if (ba[i] != bb[i]) return ba[i].CompareTo(bb[i]);
                    return 0;
                }
                return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    internal static class AppConfigStore
    {
        public static AppConfig Load()
        {
            if (!File.Exists(AppPaths.ConfigFilePath)) return new AppConfig();
            try
            {
                var cfg = Utils.DeserializeJson(File.ReadAllText(AppPaths.ConfigFilePath, Encoding.UTF8), new AppConfig());
                Utils.ActiveLanguage = cfg.Language;
                return cfg;
            }
            catch { return new AppConfig(); }
        }

        public static void Save(AppConfig cfg)
        {
            Utils.ActiveLanguage = cfg.Language;
            File.WriteAllText(AppPaths.ConfigFilePath, Utils.SerializeJson(cfg), Encoding.UTF8);
        }
    }

    internal static class PasswordLock
    {
        private static bool _Locked;
        public static bool HasPassword => File.Exists(AppPaths.PasswordFilePath);
        public static bool Locked { get => _Locked && HasPassword; set { if (value && HasPassword) _Locked = true; } }

        public static void SetPassword(string pw)
        {
            if (string.IsNullOrEmpty(pw)) { if (File.Exists(AppPaths.PasswordFilePath)) File.Delete(AppPaths.PasswordFilePath); _Locked = false; return; }
            byte[] salt = new byte[16];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(salt);
            using var pbkdf2 = new Rfc2898DeriveBytes(pw, salt, 100_000, HashAlgorithmName.SHA256);
            File.WriteAllText(AppPaths.PasswordFilePath, Convert.ToBase64String(salt) + ":" + Convert.ToBase64String(pbkdf2.GetBytes(32)), Encoding.UTF8);
        }

        public static bool Unlock(string pw)
        {
            if (!HasPassword) return true;
            try
            {
                var parts = File.ReadAllText(AppPaths.PasswordFilePath, Encoding.UTF8).Split(':');
                if (parts.Length != 2) return false;
                byte[] salt = Convert.FromBase64String(parts[0]); byte[] exp = Convert.FromBase64String(parts[1]);
                using var pbkdf2 = new Rfc2898DeriveBytes(pw, salt, 100_000, HashAlgorithmName.SHA256);
                byte[] got = pbkdf2.GetBytes(32);
                int diff = 0; for (int i = 0; i < 32; ++i) diff |= exp[i] ^ got[i];
                if (diff == 0) { _Locked = false; return true; }
            }
            catch { }
            return false;
        }
    }

    internal static class IpInfoLookupHelper
    {
        private static readonly ConcurrentDictionary<string, string> Cache = new(StringComparer.OrdinalIgnoreCase);
        private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(4) };

        internal static async System.Threading.Tasks.Task<string> LookupFormattedIpInfoAsync(IPAddress ip, CancellationToken ct = default)
        {
            string key = ip.ToString();
            if (Cache.TryGetValue(key, out string? hit)) return hit;
            var netKind = Utils.ClassifyIp(key);
            if (netKind != RemoteNetworkKind.Internet)
            {
                string localMsg = netKind == RemoteNetworkKind.Loopback ? "Loopback" : "Local / LAN";
                Cache[key] = localMsg;
                return localMsg;
            }
            string rdns = string.Empty;
            try { var host = await Dns.GetHostEntryAsync(ip).ConfigureAwait(false); if (!string.IsNullOrEmpty(host?.HostName)) rdns = host.HostName; } catch { }
            string geo = string.Empty;
            try
            {
                string json = await Http.GetStringAsync($"http://ip-api.com/json/{key}?fields=status,country,city,isp,as").ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                if (root.TryGetProperty("status", out var st) && st.GetString() == "success")
                {
                    string c = root.TryGetProperty("country", out var pc) ? pc.GetString() ?? "" : "";
                    string city = root.TryGetProperty("city", out var pcity) ? pcity.GetString() ?? "" : "";
                    string isp = root.TryGetProperty("isp", out var pi) ? pi.GetString() ?? "" : "";
                    geo = $"{city}, {c} | {isp}".Trim(' ', ',', '|');
                }
            }
            catch { }
            string res = string.IsNullOrEmpty(geo) ? (string.IsNullOrEmpty(rdns) ? Utils.T("(No GeoIP)", "(Không có thông tin IP)") : $"rDNS: {rdns}")
                : (string.IsNullOrEmpty(rdns) ? geo : $"{geo} | rDNS: {rdns}");
            Cache[key] = res;
            return res;
        }
    }
}
