using Renci.SshNet;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LinuxFWController
{
    internal sealed class SshExecResult
    {
        public int ExitCode { get; set; }
        public string StdOut { get; set; } = string.Empty;
        public string StdErr { get; set; } = string.Empty;
        public bool Success => ExitCode == 0;
    }

    internal sealed class SshLinuxFwClient : IDisposable
    {
        private readonly object ClientLock = new();
        private SshClient? Client;
        private SshClient? JumpClient;
        private ForwardedPortLocal? JumpForward;
        private SshHostProfile? ActiveProfile;

        private static ConnectionInfo BuildConnectionInfo(string host, int port, string user, SshAuthKind authKind, string encPassword, string keyPath, string encPassphrase, int timeoutSec = 10)
        {
            var authMethods = new List<AuthenticationMethod>();
            if (authKind == SshAuthKind.PrivateKey)
            {
                if (string.IsNullOrWhiteSpace(keyPath) || !File.Exists(keyPath))
                    throw new FileNotFoundException(Utils.T("SSH private key file not found.", "Không tìm thấy tệp Private Key SSH."), keyPath);
                string pass = Utils.UnprotectSecret(encPassphrase);
                var keyFile = string.IsNullOrEmpty(pass) ? new PrivateKeyFile(keyPath) : new PrivateKeyFile(keyPath, pass);
                authMethods.Add(new PrivateKeyAuthenticationMethod(user, keyFile));
            }
            else
            {
                authMethods.Add(new PasswordAuthenticationMethod(user, Utils.UnprotectSecret(encPassword)));
            }
            return new ConnectionInfo(host, port, user, authMethods.ToArray()) { Timeout = TimeSpan.FromSeconds(timeoutSec) };
        }

        private Dictionary<string, (long Rx, long Tx)>? LastIfBytes;
        private long LastIfTicks = Stopwatch.GetTimestamp();
        private Dictionary<string, (long Tx, long Rx)>? LastSocketBytes;
        private long LastSocketTicks = Stopwatch.GetTimestamp();
        private long LastCpuTotal;
        private long LastCpuIdle;

        public bool IsConnected { get { lock (ClientLock) return Client != null && Client.IsConnected; } }
        public bool IsAgentInstalled { get; private set; }
        public SshHostProfile? CurrentProfile { get { lock (ClientLock) return ActiveProfile; } }
        public long TotalRxBytesPerSec { get; private set; }
        public long TotalTxBytesPerSec { get; private set; }
        public double HostCpuPercent { get; private set; }
        public long HostMemTotalBytes { get; private set; }
        public long HostMemUsedBytes { get; private set; }
        public IReadOnlyDictionary<int, RemoteProcessMeta>? LastProcessMetrics { get; private set; }
        private NativeProbeResult? LastNativeProbe;

        public LinuxFwServerConfig? InitialConfigSnapshot { get; private set; }
        public bool HasSessionMutations { get; set; }

        internal static string FormatHostKeyFingerprint(Renci.SshNet.Common.HostKeyEventArgs e)
        {
            string sha = !string.IsNullOrWhiteSpace(e.FingerPrintSHA256)
                ? e.FingerPrintSHA256
                : BitConverter.ToString(e.FingerPrint ?? Array.Empty<byte>()).Replace("-", ":");
            return $"{e.HostKeyName}:{sha}";
        }

        internal static bool VerifyHostKeyTofu(
            string? expectedFingerprint,
            string actualFingerprint,
            Func<string, string, string, bool>? onKeyChanged,
            string hostLabel,
            out string updatedFingerprint)
        {
            string expected = (expectedFingerprint ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(expected))
            {
                updatedFingerprint = actualFingerprint;
                return true;
            }
            if (string.Equals(expected, actualFingerprint, StringComparison.Ordinal))
            {
                updatedFingerprint = expected;
                return true;
            }
            if (onKeyChanged != null && onKeyChanged(hostLabel, expected, actualFingerprint))
            {
                updatedFingerprint = actualFingerprint;
                return true;
            }
            updatedFingerprint = expected;
            return false;
        }

        public Task ConnectAsync(SshHostProfile profile, CancellationToken ct = default, Func<string, string, string, bool>? onHostKeyChanged = null)
        {
            return Task.Run(() =>
            {
                ct.ThrowIfCancellationRequested();
                Disconnect();

                SshClient? jumpCli = null;
                ForwardedPortLocal? jumpFwd = null;
                string connectHost = profile.Host;
                int connectPort = profile.Port;
                string? hostKeyMismatchMsg = null;

                try
                {
                    if (profile.UseJumpHost)
                    {
                        if (string.IsNullOrWhiteSpace(profile.JumpHost))
                            throw new InvalidOperationException(Utils.T("Jump Host IP / domain is required.", "Vui lòng nhập IP / Tên miền Jump Host."));
                        var jumpConn = BuildConnectionInfo(profile.JumpHost.Trim(), Math.Max(1, profile.JumpPort), string.IsNullOrWhiteSpace(profile.JumpUsername) ? "root" : profile.JumpUsername.Trim(),
                            profile.JumpAuthKind, profile.JumpEncryptedPassword, profile.JumpPrivateKeyPath, profile.JumpEncryptedPassphrase, timeoutSec: 12);
                        jumpCli = new SshClient(jumpConn) { KeepAliveInterval = TimeSpan.FromSeconds(20) };
                        jumpCli.HostKeyReceived += (_, e) =>
                        {
                            string actual = FormatHostKeyFingerprint(e);
                            bool ok = VerifyHostKeyTofu(profile.TrustedJumpHostKeyFingerprint, actual, onHostKeyChanged, $"{profile.JumpHost}:{profile.JumpPort} (Jump Host)", out string nextFp);
                            e.CanTrust = ok;
                            if (ok) profile.TrustedJumpHostKeyFingerprint = nextFp;
                            else hostKeyMismatchMsg = Utils.T(
                                $"SSH Jump Host key verification failed for {profile.JumpHost}:{profile.JumpPort}!\nExpected: {profile.TrustedJumpHostKeyFingerprint}\nActual: {actual}",
                                $"Cảnh báo: Khóa SSH Jump Host ({profile.JumpHost}:{profile.JumpPort}) đã thay đổi!\nKhóa đã lưu: {profile.TrustedJumpHostKeyFingerprint}\nKhóa hiện tại: {actual}");
                        };
                        try { jumpCli.Connect(); }
                        catch when (hostKeyMismatchMsg != null) { throw new InvalidOperationException(hostKeyMismatchMsg); }
                        jumpFwd = new ForwardedPortLocal("127.0.0.1", 0, profile.Host.Trim(), (uint)Math.Max(1, profile.Port));
                        jumpCli.AddForwardedPort(jumpFwd);
                        jumpFwd.Start();
                        connectHost = "127.0.0.1";
                        connectPort = (int)jumpFwd.BoundPort;
                    }

                    var connInfo = BuildConnectionInfo(connectHost, connectPort, profile.Username, profile.AuthKind, profile.EncryptedPassword, profile.PrivateKeyPath, profile.EncryptedPassphrase, timeoutSec: 12);
                    var client = new SshClient(connInfo) { KeepAliveInterval = TimeSpan.FromSeconds(20) };
                    client.HostKeyReceived += (_, e) =>
                    {
                        string actual = FormatHostKeyFingerprint(e);
                        bool ok = VerifyHostKeyTofu(profile.TrustedHostKeyFingerprint, actual, onHostKeyChanged, $"{profile.Host}:{profile.Port}", out string nextFp);
                        e.CanTrust = ok;
                        if (ok) profile.TrustedHostKeyFingerprint = nextFp;
                        else hostKeyMismatchMsg = Utils.T(
                            $"SSH Host key verification failed for {profile.Host}:{profile.Port}!\nExpected: {profile.TrustedHostKeyFingerprint}\nActual: {actual}",
                            $"Cảnh báo: Khóa SSH của máy chủ ({profile.Host}:{profile.Port}) đã thay đổi (nguy cơ MITM)!\nKhóa đã lưu: {profile.TrustedHostKeyFingerprint}\nKhóa hiện tại: {actual}");
                    };
                    try { client.Connect(); }
                    catch when (hostKeyMismatchMsg != null) { throw new InvalidOperationException(hostKeyMismatchMsg); }

                    lock (ClientLock)
                    {
                        Client = client;
                        JumpClient = jumpCli;
                        JumpForward = jumpFwd;
                        ActiveProfile = Utils.DeepClone(profile);
                        LastIfBytes = null;
                        LastSocketBytes = null;
                        LastCpuTotal = 0;
                        LastCpuIdle = 0;
                        TotalRxBytesPerSec = 0;
                        TotalTxBytesPerSec = 0;
                        HostCpuPercent = 0;
                        HostMemTotalBytes = 0;
                        HostMemUsedBytes = 0;
                        LastProcessMetrics = null;
                        InitialConfigSnapshot = null;
                        HasSessionMutations = false;
                        IsAgentInstalled = false;
                        LastNativeProbe = null;
                    }
                }
                catch
                {
                    try { jumpFwd?.Stop(); jumpFwd?.Dispose(); } catch { }
                    try { if (jumpCli?.IsConnected == true) jumpCli.Disconnect(); jumpCli?.Dispose(); } catch { }
                    throw;
                }
            }, ct);
        }

        public void Disconnect()
        {
            lock (ClientLock)
            {
                if (Client != null)
                {
                    try { if (Client.IsConnected) Client.Disconnect(); } catch { }
                    try { Client.Dispose(); } catch { }
                    Client = null;
                }
                if (JumpForward != null)
                {
                    try { if (JumpForward.IsStarted) JumpForward.Stop(); } catch { }
                    try { JumpForward.Dispose(); } catch { }
                    JumpForward = null;
                }
                if (JumpClient != null)
                {
                    try { if (JumpClient.IsConnected) JumpClient.Disconnect(); } catch { }
                    try { JumpClient.Dispose(); } catch { }
                    JumpClient = null;
                }
                ActiveProfile = null;
                InitialConfigSnapshot = null;
                HasSessionMutations = false;
                IsAgentInstalled = false;
                LastNativeProbe = null;
                TotalRxBytesPerSec = 0;
                TotalTxBytesPerSec = 0;
                LastCpuTotal = 0;
                LastCpuIdle = 0;
                HostCpuPercent = 0;
                HostMemTotalBytes = 0;
                HostMemUsedBytes = 0;
                LastProcessMetrics = null;
            }
        }

        public async Task<SshExecResult> RunCommandAsync(string command, bool asRoot = true, int timeoutSec = 25)
            => await Task.Run(() => RunCommandSync(command, asRoot, timeoutSec)).ConfigureAwait(false);

        private SshExecResult RunCommandSync(string command, bool asRoot, int timeoutSec)
        {
            SshClient? cli;
            SshHostProfile? prof;
            lock (ClientLock)
            {
                cli = Client;
                prof = ActiveProfile;
                if (cli == null || !cli.IsConnected || prof == null)
                    throw new InvalidOperationException(Utils.T("Not connected to any Linux host.", "Chưa kết nối tới máy chủ Linux qua SSH."));
            }

            string wrapped = BuildWrappedCommand(command, prof, asRoot);
            using var cmd = cli.CreateCommand(wrapped);
            cmd.CommandTimeout = TimeSpan.FromSeconds(timeoutSec);
            string stdout = cmd.Execute();
            return new SshExecResult { ExitCode = cmd.ExitStatus ?? -1, StdOut = stdout ?? string.Empty, StdErr = cmd.Error ?? string.Empty };
        }

        private static string BuildWrappedCommand(string command, SshHostProfile prof, bool asRoot)
        {
            bool isRoot = string.Equals(prof.Username?.Trim(), "root", StringComparison.Ordinal);
            if (!asRoot || isRoot || !prof.UseSudo) return command;
            string pw = prof.SudoSameAsSshPassword ? Utils.UnprotectSecret(prof.EncryptedPassword) : Utils.UnprotectSecret(prof.EncryptedSudoPassword);
            string escCmd = command.Replace("'", "'\\''");
            if (string.IsNullOrEmpty(pw)) return $"sudo -n sh -c '{escCmd}'";
            return $"printf '%s\\n' '{pw.Replace("'", "'\\''")}' | sudo -S -p '' sh -c '{escCmd}'";
        }

        public async Task<bool> IsAgentInstalledAsync()
        {
            var r = await RunCommandAsync("command -v linuxfw >/dev/null 2>&1 || test -x /usr/local/bin/linuxfw", asRoot: false).ConfigureAwait(false);
            IsAgentInstalled = r.Success;
            return r.Success;
        }

        public async Task DeployOrUpdateAgentAsync()
        {
            var archRes = await RunCommandAsync("uname -m", asRoot: false).ConfigureAwait(false);
            string arch = archRes.StdOut.Trim().ToLowerInvariant();
            string binName = (arch.Contains("aarch64") || arch.Contains("arm64")) ? "linuxfw-linux-arm64" : "linuxfw-linux-amd64";

            string binPath = Path.Combine(AppPaths.BundledDistPath, binName);
            string installShPath = Path.Combine(AppPaths.BundledDistPath, "install.sh");
            string svcPath = Path.Combine(AppPaths.BundledDistPath, "linuxfw.service");
            if (!File.Exists(binPath) || !File.Exists(installShPath) || !File.Exists(svcPath))
                throw new FileNotFoundException(Utils.T($"Missing LinuxFW agent bundle files in {AppPaths.BundledDistPath}", $"Không thấy tệp cài đặt linuxfw trong {AppPaths.BundledDistPath}"), binPath);

            var (prof, sftpHost, sftpPort) = GetSftpEndpoint();
            string remoteDir = $"/tmp/linuxfw-deploy-{Guid.NewGuid():N}";

            await Task.Run(() =>
            {
                var sftpConn = BuildConnectionInfo(sftpHost, sftpPort, prof.Username, prof.AuthKind, prof.EncryptedPassword, prof.PrivateKeyPath, prof.EncryptedPassphrase, timeoutSec: 15);
                using var sftp = new SftpClient(sftpConn) { BufferSize = 32768 };
                string? sftpMismatch = null;
                sftp.HostKeyReceived += (_, e) =>
                {
                    string actual = FormatHostKeyFingerprint(e);
                    bool ok = VerifyHostKeyTofu(prof.TrustedHostKeyFingerprint, actual, null, $"{prof.Host}:{prof.Port}", out string _);
                    e.CanTrust = ok;
                    if (!ok) sftpMismatch = Utils.T("SFTP host key mismatch detected.", "Phát hiện khóa SSH SFTP không khớp với khóa đã tin cậy.");
                };
                try { sftp.Connect(); }
                catch when (sftpMismatch != null) { throw new InvalidOperationException(sftpMismatch); }
                // SSH.NET ChangePermissions expects decimal digits of octal (700 = rwx------, 600 = rw-------), not 0x1C0/0x180.
                sftp.CreateDirectory(remoteDir);
                sftp.ChangePermissions(remoteDir, SftpModeOwnerRwx);

                using (var fs = File.OpenRead(binPath)) sftp.UploadFile(fs, $"{remoteDir}/{binName}", true);
                sftp.ChangePermissions($"{remoteDir}/{binName}", SftpModeOwnerRwx);
                string installLf = File.ReadAllText(installShPath, Encoding.UTF8).Replace("\r\n", "\n");
                using (var ms1 = new MemoryStream(Encoding.UTF8.GetBytes(installLf))) sftp.UploadFile(ms1, $"{remoteDir}/install.sh", true);
                sftp.ChangePermissions($"{remoteDir}/install.sh", SftpModeOwnerRwx);
                string svcLf = File.ReadAllText(svcPath, Encoding.UTF8).Replace("\r\n", "\n");
                using (var ms2 = new MemoryStream(Encoding.UTF8.GetBytes(svcLf))) sftp.UploadFile(ms2, $"{remoteDir}/linuxfw.service", true);
                sftp.ChangePermissions($"{remoteDir}/linuxfw.service", SftpModeOwnerRw);
            }).ConfigureAwait(false);

            var res = await RunCommandAsync($"chmod +x '{remoteDir}/install.sh' && bash '{remoteDir}/install.sh'; rc=$?; rm -rf '{remoteDir}'; exit $rc", asRoot: true, timeoutSec: 90).ConfigureAwait(false);
            if (!res.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(res.StdErr) ? res.StdErr : res.StdOut);
            IsAgentInstalled = true;
            LastNativeProbe = null;
        }

        public async Task<HostStatusSnapshot> GetStatusAsync()
        {
            if (IsAgentInstalled)
            {
                var r = await RunCommandAsync("/usr/local/bin/linuxfw status", asRoot: true).ConfigureAwait(false);
                if (r.Success || !string.IsNullOrWhiteSpace(r.StdOut))
                    return Utils.DeserializeJson(r.StdOut, new HostStatusSnapshot());
                if (!await IsAgentInstalledAsync().ConfigureAwait(false))
                    return await GetNativeStatusAsync().ConfigureAwait(false);
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : "linuxfw status failed");
            }
            return await GetNativeStatusAsync().ConfigureAwait(false);
        }

        private async Task<HostStatusSnapshot> GetNativeStatusAsync()
        {
            var r = await RunCommandAsync(NativeFirewallHelper.ProbeScript, asRoot: true, timeoutSec: 20).ConfigureAwait(false);
            var probe = NativeFirewallHelper.ParseProbeOutput(r.StdOut);
            LastNativeProbe = probe;
            return Utils.DeepClone(probe.Snapshot);
        }

        public async Task<string> ImportNativeRulesAsync()
        {
            if (!IsAgentInstalled)
            {
                var st = await GetNativeStatusAsync().ConfigureAwait(false);
                int total = st.Config.LanRules.Count + st.Config.AppExceptions.Sum(x => x.Rules?.Count ?? 0);
                return Utils.T($"Loaded {total} rule(s) directly from {(string.IsNullOrEmpty(st.NativeFirewall) ? "native firewall" : st.NativeFirewall)}.",
                               $"Đã nạp trực tiếp {total} quy tắc từ {(string.IsNullOrEmpty(st.NativeFirewall) ? "tường lửa gốc" : st.NativeFirewall)}.");
            }
            var r = await RunCommandAsync("/usr/local/bin/linuxfw import-native", asRoot: true, timeoutSec: 25).ConfigureAwait(false);
            if (!r.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            return r.StdOut.Trim();
        }

        public async Task<PacketSimulateResult> EvalPacketAsync(PacketSimulateContext ctx)
        {
            if (!IsAgentInstalled)
                throw new InvalidOperationException(Utils.T("Packet simulation (Eval) requires linuxfw installed on Linux.", "Tính năng giả lập gói tin (Eval) yêu cầu cài linuxfw trên máy chủ."));
            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(Utils.SerializeJson(ctx)));
            var r = await RunCommandAsync($"printf '%s' '{b64}' | base64 -d | /usr/local/bin/linuxfw eval", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            return Utils.DeserializeJson(r.StdOut, new PacketSimulateResult());
        }

        public async Task<string> InspectRawFirewallAsync()
        {
            if (!IsAgentInstalled)
            {
                var rNative = await RunCommandAsync(NativeFirewallHelper.RawInspectScript, asRoot: true, timeoutSec: 15).ConfigureAwait(false);
                return string.IsNullOrWhiteSpace(rNative.StdOut) ? rNative.StdErr : rNative.StdOut;
            }
            var r = await RunCommandAsync("/usr/local/bin/linuxfw inspect-nft", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(r.StdOut) ? r.StdErr : r.StdOut;
        }

        public async Task<List<ConfigSnapshotInfo>> ListServerBackupsAsync()
        {
            if (!IsAgentInstalled) return new List<ConfigSnapshotInfo>();
            var r = await RunCommandAsync("/usr/local/bin/linuxfw backups list", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            return Utils.DeserializeJson(r.StdOut, new List<ConfigSnapshotInfo>());
        }

        public async Task RestoreServerBackupAsync(string snapshotName)
        {
            if (!IsAgentInstalled)
                throw new InvalidOperationException(Utils.T("Server config snapshots require linuxfw installed on Linux.", "Snapshot cấu hình máy chủ yêu cầu cài linuxfw trên máy chủ."));
            string safe = Path.GetFileName(snapshotName ?? string.Empty).Replace("'", string.Empty);
            var r = await RunCommandAsync($"/usr/local/bin/linuxfw backups restore '{safe}'", asRoot: true, timeoutSec: 20).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            HasSessionMutations = true;
        }

        public async Task TestWebhookAsync(string url)
        {
            if (!IsAgentInstalled)
                throw new InvalidOperationException(Utils.T("Webhook alerts require linuxfw installed on Linux.", "Cảnh báo Webhook yêu cầu cài linuxfw trên máy chủ."));
            string esc = (url ?? string.Empty).Replace("'", "'\\''");
            var r = await RunCommandAsync($"/usr/local/bin/linuxfw test-webhook '{esc}'", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
        }

        public async Task<List<DockerPortBinding>> GetDockerBindingsAsync()
        {
            const string cmd =
                "(docker ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null || podman ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null || true); " +
                "echo '===DOCKERNET==='; " +
                "(ids=$(docker ps -q 2>/dev/null); [ -n \"$ids\" ] && docker inspect --format '{{.Id}}|{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}}{{if $v.GlobalIPv6Address}},{{$v.GlobalIPv6Address}}{{end}};{{end}}' $ids 2>/dev/null || true)";
            var r = await RunCommandAsync(cmd, asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            return ParseDockerPsLines(r.StdOut);
        }

        internal static List<DockerPortBinding> ParseDockerPsLines(string output)
        {
            string psOut = output ?? string.Empty;
            var netMap = new Dictionary<string, (string Net, string Ip)>(StringComparer.OrdinalIgnoreCase);
            int marker = psOut.IndexOf("===DOCKERNET===", StringComparison.Ordinal);
            if (marker >= 0)
            {
                string netOut = psOut.Substring(marker + 15);
                psOut = psOut.Substring(0, marker);
                foreach (string raw in netOut.Replace("\r\n", "\n").Split('\n'))
                {
                    string line = raw.Trim();
                    var parts = line.Split('|');
                    if (parts.Length < 2) continue;
                    string fullId = parts[0].Trim();
                    string cName = parts.Length >= 3 ? parts[1].Trim().TrimStart('/') : string.Empty;
                    string pairs = parts[parts.Length - 1].Trim();
                    var nets = new List<string>();
                    var ips = new List<string>();
                    foreach (string kv in pairs.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        int eq = kv.IndexOf('=');
                        if (eq <= 0) continue;
                        string n = kv.Substring(0, eq).Trim();
                        string ip = kv.Substring(eq + 1).Trim();
                        if (!string.IsNullOrEmpty(n)) nets.Add(n);
                        if (!string.IsNullOrEmpty(ip)) ips.Add(ip);
                    }
                    var val = (string.Join(", ", nets), string.Join(", ", ips));
                    if (!string.IsNullOrEmpty(fullId))
                    {
                        netMap[fullId] = val;
                        if (fullId.Length >= 12) netMap[fullId.Substring(0, 12)] = val;
                    }
                    if (!string.IsNullOrEmpty(cName)) netMap[cName] = val;
                }
            }

            var list = new List<DockerPortBinding>();
            foreach (string raw in psOut.Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                var cols = line.Split('|');
                if (cols.Length < 5) continue;
                string id = cols[0].Trim(), name = cols[1].Trim(), img = cols[2].Trim(), status = cols[3].Trim(), ports = cols[4].Trim();
                if (!netMap.TryGetValue(id, out var netInfo) && !netMap.TryGetValue(name.TrimStart('/'), out netInfo))
                    netInfo = (string.Empty, string.Empty);
                if (string.IsNullOrEmpty(ports))
                {
                    list.Add(new DockerPortBinding
                    {
                        ContainerId = id, ContainerName = name, Image = img, Status = status,
                        NetworkName = netInfo.Net ?? string.Empty, ContainerIP = netInfo.Ip ?? string.Empty
                    });
                    continue;
                }
                foreach (string tok in ports.Split(','))
                {
                    string p = tok.Trim();
                    int arrow = p.IndexOf("->", StringComparison.Ordinal);
                    if (arrow > 0)
                    {
                        string left = p.Substring(0, arrow).Trim();
                        string right = p.Substring(arrow + 2).Trim();
                        int col = left.LastIndexOf(':');
                        string hostIp = col >= 0 ? left.Substring(0, col).Trim('[', ']') : "0.0.0.0";
                        string hpStr = col >= 0 ? left.Substring(col + 1) : left;
                        var slash = right.Split('/');
                        if (int.TryParse(hpStr, out int hostPort) && int.TryParse(slash[0], out int contPort))
                        {
                            list.Add(new DockerPortBinding
                            {
                                ContainerId = id,
                                ContainerName = name,
                                Image = img,
                                Status = status,
                                NetworkName = netInfo.Net ?? string.Empty,
                                ContainerIP = netInfo.Ip ?? string.Empty,
                                HostIP = string.IsNullOrEmpty(hostIp) ? "::" : hostIp,
                                HostPort = hostPort,
                                ContainerPort = contPort,
                                Protocol = slash.Length > 1 ? slash[1].ToLowerInvariant() : "tcp"
                            });
                        }
                    }
                }
            }
            return list;
        }

        public async Task UninstallAgentAsync()
        {
            const string cmd =
                "systemctl stop linuxfw 2>/dev/null || true; " +
                "systemctl disable linuxfw 2>/dev/null || true; " +
                "/usr/local/bin/linuxfw restore-native 2>/dev/null || true; " +
                "rm -f /etc/systemd/system/linuxfw.service; " +
                "systemctl daemon-reload 2>/dev/null || true; " +
                "nft delete table inet linuxfw 2>/dev/null || true; " +
                "rm -f /usr/local/bin/linuxfw /run/linuxfw.sock";
            var r = await RunCommandAsync(cmd, asRoot: true, timeoutSec: 30).ConfigureAwait(false);
            if (!r.Success && !string.IsNullOrWhiteSpace(r.StdErr))
                throw new InvalidOperationException(r.StdErr);
            IsAgentInstalled = false;
            LastNativeProbe = null;
        }

        public async Task CaptureInitialSnapshotAsync()
        {
            if (!IsAgentInstalled) return;
            try
            {
                var st = await GetStatusAsync().ConfigureAwait(false);
                InitialConfigSnapshot = Utils.DeepClone(st.Config);
                HasSessionMutations = false;
            }
            catch { }
        }

        public async Task RestoreInitialSnapshotAsync()
        {
            if (InitialConfigSnapshot == null || !IsConnected) return;
            await PushServerConfigAsync(InitialConfigSnapshot, markMutation: false).ConfigureAwait(false);
            HasSessionMutations = false;
        }

        internal const int InlineBase64ThresholdBytes = 24 * 1024;
        internal const int Base64ChunkChars = 24_000;

        internal static IEnumerable<string> SplitIntoChunks(string text, int chunkSize)
        {
            if (string.IsNullOrEmpty(text)) yield break;
            for (int i = 0; i < text.Length; i += chunkSize)
                yield return text.Substring(i, Math.Min(chunkSize, text.Length - i));
        }

        private (SshHostProfile Profile, string Host, int Port) GetSftpEndpoint()
        {
            lock (ClientLock)
            {
                if (Client == null || !Client.IsConnected || ActiveProfile == null)
                    throw new InvalidOperationException(Utils.T("Not connected to any Linux host.", "Chưa kết nối tới máy chủ Linux qua SSH."));
                var prof = Utils.DeepClone(ActiveProfile);
                if (JumpForward != null && JumpForward.IsStarted)
                    return (prof, "127.0.0.1", (int)JumpForward.BoundPort);
                return (prof, prof.Host, prof.Port);
            }
        }

        internal const short SftpModeOwnerRwx = 700;
        internal const short SftpModeOwnerRw = 600;

        /// <summary>
        /// Uploads arbitrary-sized bytes to a remote /tmp path via SFTP (falling back to chunked base64 exec)
        /// so SSH exec channel packets never exceed SSH.NET's 68,536-byte limit.
        /// </summary>
        private async Task UploadBytesToRemoteTempAsync(byte[] bytes, string remoteTempPath)
        {
            var (prof, sftpHost, sftpPort) = GetSftpEndpoint();
            string? sftpKeyErr = null;
            try
            {
                await Task.Run(() =>
                {
                    var sftpConn = BuildConnectionInfo(sftpHost, sftpPort, prof.Username, prof.AuthKind, prof.EncryptedPassword, prof.PrivateKeyPath, prof.EncryptedPassphrase, timeoutSec: 15);
                    using var sftp = new SftpClient(sftpConn) { BufferSize = 32768 };
                    sftp.HostKeyReceived += (_, e) =>
                    {
                        string actual = FormatHostKeyFingerprint(e);
                        bool ok = VerifyHostKeyTofu(prof.TrustedHostKeyFingerprint, actual, null, $"{prof.Host}:{prof.Port}", out string _);
                        e.CanTrust = ok;
                        if (!ok) sftpKeyErr = Utils.T("SFTP host key mismatch detected.", "Phát hiện khóa SSH SFTP không khớp với khóa đã tin cậy.");
                    };
                    sftp.Connect();
                    using var ms = new MemoryStream(bytes, writable: false);
                    sftp.UploadFile(ms, remoteTempPath, true);
                    sftp.ChangePermissions(remoteTempPath, SftpModeOwnerRw);
                }).ConfigureAwait(false);
                return;
            }
            catch when (sftpKeyErr == null)
            {
                // Fall back to chunked base64 over exec when SFTP subsystem is unavailable.
            }
            if (sftpKeyErr != null)
                throw new InvalidOperationException(sftpKeyErr);

            string b64 = Convert.ToBase64String(bytes);
            if (b64.Length == 0)
            {
                var emptyRes = await RunCommandAsync($"umask 077 && : > '{remoteTempPath}'", asRoot: false, timeoutSec: 15).ConfigureAwait(false);
                if (!emptyRes.Success)
                    throw new InvalidOperationException(!string.IsNullOrWhiteSpace(emptyRes.StdErr) ? emptyRes.StdErr : emptyRes.StdOut);
                return;
            }

            string b64Tmp = $"{remoteTempPath}.b64";
            bool first = true;
            try
            {
                foreach (string chunk in SplitIntoChunks(b64, Base64ChunkChars))
                {
                    string cmd = first
                        ? $"umask 077 && printf '%s' '{chunk}' > '{b64Tmp}'"
                        : $"printf '%s' '{chunk}' >> '{b64Tmp}'";
                    first = false;
                    var chunkRes = await RunCommandAsync(cmd, asRoot: false, timeoutSec: 20).ConfigureAwait(false);
                    if (!chunkRes.Success)
                        throw new InvalidOperationException(!string.IsNullOrWhiteSpace(chunkRes.StdErr) ? chunkRes.StdErr : chunkRes.StdOut);
                }

                var decRes = await RunCommandAsync($"umask 077 && base64 -d '{b64Tmp}' > '{remoteTempPath}'; rc=$?; rm -f '{b64Tmp}'; exit $rc", asRoot: false, timeoutSec: 30).ConfigureAwait(false);
                if (!decRes.Success)
                    throw new InvalidOperationException(!string.IsNullOrWhiteSpace(decRes.StdErr) ? decRes.StdErr : decRes.StdOut);
            }
            catch
            {
                try { await RunCommandAsync($"rm -f '{b64Tmp}' '{remoteTempPath}'", asRoot: false, timeoutSec: 10).ConfigureAwait(false); } catch { }
                throw;
            }
        }

        public async Task PushServerConfigAsync(LinuxFwServerConfig cfg, bool markMutation = true)
        {
            if (!IsAgentInstalled)
            {
                await PushNativeConfigAsync(cfg).ConfigureAwait(false);
                return;
            }
            byte[] bytes = Encoding.UTF8.GetBytes(Utils.SerializeJson(cfg));
            SshExecResult r;
            if (bytes.Length <= InlineBase64ThresholdBytes)
            {
                string b64 = Convert.ToBase64String(bytes);
                r = await RunCommandAsync($"printf '%s' '{b64}' | base64 -d | /usr/local/bin/linuxfw set-config", asRoot: true, timeoutSec: 25).ConfigureAwait(false);
            }
            else
            {
                string remoteTmp = $"/tmp/lfw_{Guid.NewGuid():N}.json";
                await UploadBytesToRemoteTempAsync(bytes, remoteTmp).ConfigureAwait(false);
                r = await RunCommandAsync($"/usr/local/bin/linuxfw set-config < '{remoteTmp}'; rc=$?; rm -f '{remoteTmp}'; exit $rc", asRoot: true, timeoutSec: 45).ConfigureAwait(false);
            }
            if (!r.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            if (markMutation) HasSessionMutations = true;
        }

        private async Task PushNativeConfigAsync(LinuxFwServerConfig newCfg)
        {
            if (LastNativeProbe == null)
                await GetNativeStatusAsync().ConfigureAwait(false);
            var probe = LastNativeProbe!;
            if (!probe.Snapshot.UfwInstalled && !probe.Snapshot.FirewalldInstalled)
                throw new InvalidOperationException(Utils.T("Neither UFW nor firewalld is installed on this Linux host.", "Máy chủ Linux chưa cài UFW hoặc firewalld."));

            string defaultBackend = PortRuleHelper.ResolveDefaultNativeBackend(probe.Snapshot);
            // If caller somehow still holds a pre-clone snapshot reference, compare against LastNativeProbe baseline
            var cmds = NativeFirewallHelper.BuildDiffCommands(
                probe.Snapshot.Config,
                newCfg,
                probe.Snapshot.UfwInstalled,
                probe.Snapshot.FirewalldInstalled,
                probe.FirewalldActive,
                probe.RawUfwAdded,
                probe.RawFirewalldAll,
                defaultBackend);

            if (cmds.Count > 0)
            {
                string script = string.Join(" && ", cmds);
                var r = await RunCommandAsync(script, asRoot: true, timeoutSec: 45).ConfigureAwait(false);
                if (!r.Success)
                    throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            }
            await GetNativeStatusAsync().ConfigureAwait(false);
        }

        public async Task InstallAndEnableNativeFirewallAsync(string backend, int sshPort, bool enableAfterInstall = true)
        {
            var cmds = NativeFirewallHelper.BuildInstallAndEnableCommands(backend, sshPort, enableAfterInstall);
            var r = await RunCommandAsync(string.Join(" && ", cmds), asRoot: true, timeoutSec: 120).ConfigureAwait(false);
            if (!r.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            await GetNativeStatusAsync().ConfigureAwait(false);
        }

        public async Task SetModeAsync(string mode)
        {
            if (!IsAgentInstalled)
            {
                if (LastNativeProbe == null)
                    await GetNativeStatusAsync().ConfigureAwait(false);
                var probe = LastNativeProbe!;
                if (!probe.Snapshot.UfwInstalled && !probe.Snapshot.FirewalldInstalled)
                    throw new InvalidOperationException(Utils.T("Neither UFW nor firewalld is installed on this Linux host.", "Máy chủ Linux chưa cài UFW hoặc firewalld."));

                int sshPort;
                lock (ClientLock) sshPort = ActiveProfile?.ProtectedSshPort ?? 22;

                var cmds = new List<string>();
                if (string.Equals(mode, "Normal", StringComparison.OrdinalIgnoreCase))
                {
                    cmds.AddRange(NativeFirewallHelper.BuildEnableCommands(probe.Snapshot.UfwInstalled, probe.Snapshot.FirewalldInstalled, sshPort));
                }
                else if (string.Equals(mode, "Disabled", StringComparison.OrdinalIgnoreCase))
                {
                    if (probe.Snapshot.UfwInstalled) cmds.Add("ufw disable");
                    if (probe.Snapshot.FirewalldInstalled) cmds.Add("systemctl stop firewalld");
                }
                else
                {
                    throw new InvalidOperationException(Utils.T(
                        $"Mode '{mode}' requires linuxfw installed. Without linuxfw, you can Enable (Normal) or Disable UFW/firewalld and manage Port/IP/Docker/Blocklist rules.",
                        $"Chế độ '{mode}' cần cài đặt linuxfw. Khi chưa cài linuxfw, bạn vẫn có thể Bật (Normal) / Tắt UFW/firewalld và quản lý quy tắc Cổng, IP/LAN, Docker, Tên miền."));
                }
                if (cmds.Count > 0)
                {
                    var nr = await RunCommandAsync(string.Join(" && ", cmds), asRoot: true, timeoutSec: 25).ConfigureAwait(false);
                    if (!nr.Success)
                        throw new InvalidOperationException(!string.IsNullOrWhiteSpace(nr.StdErr) ? nr.StdErr : nr.StdOut);
                }
                await GetNativeStatusAsync().ConfigureAwait(false);
                return;
            }
            string safeMode = (mode ?? string.Empty).Replace("'", "'\\''");
            var r = await RunCommandAsync($"/usr/local/bin/linuxfw set-mode '{safeMode}'", asRoot: true).ConfigureAwait(false);
            if (!r.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            HasSessionMutations = true;
        }

        public async Task<List<BlockLogEntry>> GetBlockedLogsAsync(int max = 200)
        {
            if (!IsAgentInstalled) return new List<BlockLogEntry>();
            var r = await RunCommandAsync($"/usr/local/bin/linuxfw logs {max}", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            return LinuxParsers.ParseJsonLogs(r.StdOut);
        }

        public async Task<(List<RemoteConnectionRow> Connections, List<RemoteNetInterfaceInfo> Interfaces)> GetConnectionsAndInterfacesAsync()
        {
            const string script =
                "LC_ALL=C ss -tunapi 2>/dev/null || LC_ALL=C ss -tunap 2>/dev/null; " +
                "echo '===PS==='; " +
                "(LC_ALL=C ps -eo pid,ppid,pcpu,rss,user:32,unit:48,args --no-headers 2>/dev/null || LC_ALL=C ps -eo pid,ppid,pcpu,rss,user:32,args --no-headers 2>/dev/null || LC_ALL=C ps -eo pid,ppid,user:32,args --no-headers 2>/dev/null); " +
                "echo '===EXES==='; " +
                "for p in /proc/[0-9]*/exe; do pid=${p#/proc/}; pid=${pid%/exe}; lnk=$(readlink \"$p\" 2>/dev/null) && echo \"$pid $lnk\"; done; " +
                "echo '===NETDEV==='; cat /proc/net/dev 2>/dev/null; " +
                "echo '===IPADDR==='; ip -br addr 2>/dev/null; " +
                "echo '===SYSSTAT==='; head -n 1 /proc/stat 2>/dev/null; grep -E '^(MemTotal|MemAvailable|MemFree):' /proc/meminfo 2>/dev/null";

            var res = await RunCommandAsync(script, asRoot: true, timeoutSec: 20).ConfigureAwait(false);
            Split6(res.StdOut, out string ssPart, out string psPart, out string exePart, out string netDevPart, out string ipPart, out string sysStatPart);

            long nowTicks = Stopwatch.GetTimestamp();
            double sockSec = (double)(nowTicks - LastSocketTicks) / Stopwatch.Frequency;
            double ifSec = (double)(nowTicks - LastIfTicks) / Stopwatch.Frequency;

            var psMap = LinuxParsers.ParsePsWithExe(psPart, exePart);
            var conns = LinuxParsers.ParseSsConnections(ssPart, psMap, LastSocketBytes, sockSec, out var curSock);
            var ifaces = LinuxParsers.ParseInterfaces(netDevPart, ipPart, LastIfBytes, ifSec, out var curIf);
            LinuxParsers.ParseHostSysStat(sysStatPart, ref LastCpuTotal, ref LastCpuIdle, out double hostCpu, out long memTot, out long memUsed);

            LastProcessMetrics = psMap;
            LastSocketBytes = curSock; LastSocketTicks = nowTicks;
            LastIfBytes = curIf; LastIfTicks = nowTicks;
            HostCpuPercent = hostCpu;
            HostMemTotalBytes = memTot;
            HostMemUsedBytes = memUsed;
            TotalRxBytesPerSec = ifaces.Where(x => !string.Equals(x.Name, "lo", StringComparison.OrdinalIgnoreCase)).Sum(x => x.RxBps);
            TotalTxBytesPerSec = ifaces.Where(x => !string.Equals(x.Name, "lo", StringComparison.OrdinalIgnoreCase)).Sum(x => x.TxBps);

            return (conns, ifaces);
        }

        public async Task SampleBandwidthOnlyAsync()
        {
            if (!IsConnected) return;
            var res = await RunCommandAsync("cat /proc/net/dev 2>/dev/null", asRoot: false, timeoutSec: 5).ConfigureAwait(false);
            if (!res.Success) return;
            long nowTicks = Stopwatch.GetTimestamp();
            double ifSec = (double)(nowTicks - LastIfTicks) / Stopwatch.Frequency;
            var ifaces = LinuxParsers.ParseInterfaces(res.StdOut, string.Empty, LastIfBytes, ifSec, out var curIf);
            LastIfBytes = curIf; LastIfTicks = nowTicks;
            TotalRxBytesPerSec = ifaces.Where(x => !string.Equals(x.Name, "lo", StringComparison.OrdinalIgnoreCase)).Sum(x => x.RxBps);
            TotalTxBytesPerSec = ifaces.Where(x => !string.Equals(x.Name, "lo", StringComparison.OrdinalIgnoreCase)).Sum(x => x.TxBps);
        }

        public async Task<string> ReadRemoteFileAsync(string path)
        {
            string safe = (path ?? string.Empty).Replace("'", "'\\''");
            var r = await RunCommandAsync($"cat '{safe}' 2>/dev/null || true", asRoot: true).ConfigureAwait(false);
            return r.StdOut;
        }

        public async Task WriteRemoteFileAsync(string path, string content)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(content ?? string.Empty);
            string safe = (path ?? string.Empty).Replace("'", "'\\''");
            if (bytes.Length <= InlineBase64ThresholdBytes)
            {
                string b64 = Convert.ToBase64String(bytes);
                string tmp = $"/tmp/lfw_{Guid.NewGuid():N}.tmp";
                var r = await RunCommandAsync($"umask 022 && printf '%s' '{b64}' | base64 -d > '{tmp}' && cat '{tmp}' > '{safe}'; rc=$?; rm -f '{tmp}'; exit $rc", asRoot: true, timeoutSec: 30).ConfigureAwait(false);
                if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
                return;
            }

            string remoteTmp = $"/tmp/lfw_{Guid.NewGuid():N}.tmp";
            await UploadBytesToRemoteTempAsync(bytes, remoteTmp).ConfigureAwait(false);
            var writeRes = await RunCommandAsync($"umask 022 && cat '{remoteTmp}' > '{safe}'; rc=$?; rm -f '{remoteTmp}'; exit $rc", asRoot: true, timeoutSec: 60).ConfigureAwait(false);
            if (!writeRes.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(writeRes.StdErr) ? writeRes.StdErr : writeRes.StdOut);
        }

        private static void Split6(string raw, out string p1, out string p2, out string p3, out string p4, out string p5, out string p6)
        {
            p1 = raw ?? string.Empty; p2 = p3 = p4 = p5 = p6 = string.Empty;
            int i2 = p1.IndexOf("===PS===", StringComparison.Ordinal);
            if (i2 < 0) return;
            string rest = p1.Substring(i2 + 8); p1 = p1.Substring(0, i2);
            int i3 = rest.IndexOf("===EXES===", StringComparison.Ordinal);
            if (i3 < 0) { p2 = rest; return; }
            p2 = rest.Substring(0, i3); rest = rest.Substring(i3 + 10);
            int i4 = rest.IndexOf("===NETDEV===", StringComparison.Ordinal);
            if (i4 < 0) { p3 = rest; return; }
            p3 = rest.Substring(0, i4); rest = rest.Substring(i4 + 12);
            int i5 = rest.IndexOf("===IPADDR===", StringComparison.Ordinal);
            if (i5 < 0) { p4 = rest; return; }
            p4 = rest.Substring(0, i5); rest = rest.Substring(i5 + 12);
            int i6 = rest.IndexOf("===SYSSTAT===", StringComparison.Ordinal);
            if (i6 < 0) { p5 = rest; return; }
            p5 = rest.Substring(0, i6); p6 = rest.Substring(i6 + 13);
        }

        public void Dispose() => Disconnect();
    }
}
