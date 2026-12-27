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

        public bool IsConnected { get { lock (ClientLock) return Client != null && Client.IsConnected; } }
        public SshHostProfile? CurrentProfile { get { lock (ClientLock) return ActiveProfile; } }
        public long TotalRxBytesPerSec { get; private set; }
        public long TotalTxBytesPerSec { get; private set; }

        public LinuxFwServerConfig? InitialConfigSnapshot { get; private set; }
        public bool HasSessionMutations { get; set; }

        public Task ConnectAsync(SshHostProfile profile, CancellationToken ct = default)
        {
            return Task.Run(() =>
            {
                ct.ThrowIfCancellationRequested();
                Disconnect();

                SshClient? jumpCli = null;
                ForwardedPortLocal? jumpFwd = null;
                string connectHost = profile.Host;
                int connectPort = profile.Port;

                try
                {
                    if (profile.UseJumpHost)
                    {
                        if (string.IsNullOrWhiteSpace(profile.JumpHost))
                            throw new InvalidOperationException(Utils.T("Jump Host IP / domain is required.", "Vui lòng nhập IP / Tên miền Jump Host."));
                        var jumpConn = BuildConnectionInfo(profile.JumpHost.Trim(), Math.Max(1, profile.JumpPort), string.IsNullOrWhiteSpace(profile.JumpUsername) ? "root" : profile.JumpUsername.Trim(),
                            profile.JumpAuthKind, profile.JumpEncryptedPassword, profile.JumpPrivateKeyPath, profile.JumpEncryptedPassphrase, timeoutSec: 12);
                        jumpCli = new SshClient(jumpConn) { KeepAliveInterval = TimeSpan.FromSeconds(20) };
                        jumpCli.Connect();
                        jumpFwd = new ForwardedPortLocal("127.0.0.1", 0, profile.Host.Trim(), (uint)Math.Max(1, profile.Port));
                        jumpCli.AddForwardedPort(jumpFwd);
                        jumpFwd.Start();
                        connectHost = "127.0.0.1";
                        connectPort = (int)jumpFwd.BoundPort;
                    }

                    var connInfo = BuildConnectionInfo(connectHost, connectPort, profile.Username, profile.AuthKind, profile.EncryptedPassword, profile.PrivateKeyPath, profile.EncryptedPassphrase, timeoutSec: 12);
                    var client = new SshClient(connInfo) { KeepAliveInterval = TimeSpan.FromSeconds(20) };
                    client.Connect();

                    lock (ClientLock)
                    {
                        Client = client;
                        JumpClient = jumpCli;
                        JumpForward = jumpFwd;
                        ActiveProfile = Utils.DeepClone(profile);
                        LastIfBytes = null;
                        LastSocketBytes = null;
                        TotalRxBytesPerSec = 0;
                        TotalTxBytesPerSec = 0;
                        InitialConfigSnapshot = null;
                        HasSessionMutations = false;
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
                TotalRxBytesPerSec = 0;
                TotalTxBytesPerSec = 0;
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

            // Upload files to /tmp/linuxfw-deploy via SFTP (reuses Jump Host tunnel if active)
            SshHostProfile prof;
            string sftpHost;
            int sftpPort;
            lock (ClientLock)
            {
                if (ActiveProfile == null) throw new InvalidOperationException("Not connected");
                prof = Utils.DeepClone(ActiveProfile);
                if (JumpForward != null && JumpForward.IsStarted)
                {
                    sftpHost = "127.0.0.1";
                    sftpPort = (int)JumpForward.BoundPort;
                }
                else
                {
                    sftpHost = prof.Host;
                    sftpPort = prof.Port;
                }
            }

            await Task.Run(() =>
            {
                var sftpConn = BuildConnectionInfo(sftpHost, sftpPort, prof.Username, prof.AuthKind, prof.EncryptedPassword, prof.PrivateKeyPath, prof.EncryptedPassphrase, timeoutSec: 15);
                using var sftp = new SftpClient(sftpConn);
                sftp.Connect();
                const string remoteDir = "/tmp/linuxfw-deploy";
                if (!sftp.Exists(remoteDir)) sftp.CreateDirectory(remoteDir);

                using (var fs = File.OpenRead(binPath)) sftp.UploadFile(fs, $"{remoteDir}/{binName}", true);
                string installLf = File.ReadAllText(installShPath, Encoding.UTF8).Replace("\r\n", "\n");
                using (var ms1 = new MemoryStream(Encoding.UTF8.GetBytes(installLf))) sftp.UploadFile(ms1, $"{remoteDir}/install.sh", true);
                string svcLf = File.ReadAllText(svcPath, Encoding.UTF8).Replace("\r\n", "\n");
                using (var ms2 = new MemoryStream(Encoding.UTF8.GetBytes(svcLf))) sftp.UploadFile(ms2, $"{remoteDir}/linuxfw.service", true);
            }).ConfigureAwait(false);

            var res = await RunCommandAsync("chmod +x /tmp/linuxfw-deploy/install.sh && bash /tmp/linuxfw-deploy/install.sh && rm -rf /tmp/linuxfw-deploy", asRoot: true, timeoutSec: 90).ConfigureAwait(false);
            if (!res.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(res.StdErr) ? res.StdErr : res.StdOut);
        }

        public async Task<HostStatusSnapshot> GetStatusAsync()
        {
            var r = await RunCommandAsync("/usr/local/bin/linuxfw status", asRoot: true).ConfigureAwait(false);
            if (!r.Success && string.IsNullOrWhiteSpace(r.StdOut))
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : "linuxfw status failed");
            return Utils.DeserializeJson(r.StdOut, new HostStatusSnapshot());
        }

        public async Task<string> ImportNativeRulesAsync()
        {
            var r = await RunCommandAsync("/usr/local/bin/linuxfw import-native", asRoot: true, timeoutSec: 25).ConfigureAwait(false);
            if (!r.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            return r.StdOut.Trim();
        }

        public async Task<PacketSimulateResult> EvalPacketAsync(PacketSimulateContext ctx)
        {
            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(Utils.SerializeJson(ctx)));
            var r = await RunCommandAsync($"printf '%s' '{b64}' | base64 -d | /usr/local/bin/linuxfw eval", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            return Utils.DeserializeJson(r.StdOut, new PacketSimulateResult());
        }

        public async Task<string> InspectRawFirewallAsync()
        {
            var r = await RunCommandAsync("/usr/local/bin/linuxfw inspect-nft", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(r.StdOut) ? r.StdErr : r.StdOut;
        }

        public async Task<List<ConfigSnapshotInfo>> ListServerBackupsAsync()
        {
            var r = await RunCommandAsync("/usr/local/bin/linuxfw backups list", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            return Utils.DeserializeJson(r.StdOut, new List<ConfigSnapshotInfo>());
        }

        public async Task RestoreServerBackupAsync(string snapshotName)
        {
            string safe = Path.GetFileName(snapshotName ?? string.Empty).Replace("'", string.Empty);
            var r = await RunCommandAsync($"/usr/local/bin/linuxfw backups restore '{safe}'", asRoot: true, timeoutSec: 20).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            HasSessionMutations = true;
        }

        public async Task TestWebhookAsync(string url)
        {
            string esc = (url ?? string.Empty).Replace("'", "'\\''");
            var r = await RunCommandAsync($"/usr/local/bin/linuxfw test-webhook '{esc}'", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
        }

        public async Task<List<DockerPortBinding>> GetDockerBindingsAsync()
        {
            const string cmd =
                "(docker ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null || podman ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}' 2>/dev/null || true); " +
                "echo '===DOCKERNET==='; " +
                "(ids=$(docker ps -q 2>/dev/null); [ -n \"$ids\" ] && docker inspect --format '{{.Id}}|{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}};{{end}}' $ids 2>/dev/null || true)";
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
        }

        public async Task CaptureInitialSnapshotAsync()
        {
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

        public async Task PushServerConfigAsync(LinuxFwServerConfig cfg, bool markMutation = true)
        {
            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(Utils.SerializeJson(cfg)));
            var r = await RunCommandAsync($"printf '%s' '{b64}' | base64 -d | /usr/local/bin/linuxfw set-config", asRoot: true, timeoutSec: 25).ConfigureAwait(false);
            if (!r.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            if (markMutation) HasSessionMutations = true;
        }

        public async Task SetModeAsync(string mode)
        {
            var r = await RunCommandAsync($"/usr/local/bin/linuxfw set-mode '{mode}'", asRoot: true).ConfigureAwait(false);
            if (!r.Success)
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(r.StdErr) ? r.StdErr : r.StdOut);
            HasSessionMutations = true;
        }

        public async Task<List<BlockLogEntry>> GetBlockedLogsAsync(int max = 200)
        {
            var r = await RunCommandAsync($"/usr/local/bin/linuxfw logs {max}", asRoot: true, timeoutSec: 15).ConfigureAwait(false);
            return LinuxParsers.ParseJsonLogs(r.StdOut);
        }

        public async Task<(List<RemoteConnectionRow> Connections, List<RemoteNetInterfaceInfo> Interfaces)> GetConnectionsAndInterfacesAsync()
        {
            const string script =
                "LC_ALL=C ss -tunapi 2>/dev/null || LC_ALL=C ss -tunap 2>/dev/null; " +
                "echo '===PS==='; " +
                "(ps -eo pid,ppid,user:32,unit:48,args --no-headers 2>/dev/null || ps -eo pid,ppid,user:32,args --no-headers 2>/dev/null); " +
                "echo '===EXES==='; " +
                "for p in /proc/[0-9]*/exe; do pid=${p#/proc/}; pid=${pid%/exe}; lnk=$(readlink \"$p\" 2>/dev/null) && echo \"$pid $lnk\"; done; " +
                "echo '===NETDEV==='; cat /proc/net/dev 2>/dev/null; " +
                "echo '===IPADDR==='; ip -br addr 2>/dev/null";

            var res = await RunCommandAsync(script, asRoot: true, timeoutSec: 20).ConfigureAwait(false);
            Split5(res.StdOut, out string ssPart, out string psPart, out string exePart, out string netDevPart, out string ipPart);

            long nowTicks = Stopwatch.GetTimestamp();
            double sockSec = (double)(nowTicks - LastSocketTicks) / Stopwatch.Frequency;
            double ifSec = (double)(nowTicks - LastIfTicks) / Stopwatch.Frequency;

            var psMap = LinuxParsers.ParsePsWithExe(psPart, exePart);
            var conns = LinuxParsers.ParseSsConnections(ssPart, psMap, LastSocketBytes, sockSec, out var curSock);
            var ifaces = LinuxParsers.ParseInterfaces(netDevPart, ipPart, LastIfBytes, ifSec, out var curIf);

            LastSocketBytes = curSock; LastSocketTicks = nowTicks;
            LastIfBytes = curIf; LastIfTicks = nowTicks;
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
            var r = await RunCommandAsync($"cat '{path.Replace("'", string.Empty)}' 2>/dev/null || true", asRoot: true).ConfigureAwait(false);
            return r.StdOut;
        }

        public async Task WriteRemoteFileAsync(string path, string content)
        {
            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(content ?? string.Empty));
            string safe = path.Replace("'", string.Empty);
            string tmp = $"/tmp/lfw_{Guid.NewGuid():N}.tmp";
            var r = await RunCommandAsync($"printf '%s' '{b64}' | base64 -d > {tmp} && mv {tmp} '{safe}'", asRoot: true, timeoutSec: 30).ConfigureAwait(false);
            if (!r.Success) throw new InvalidOperationException(r.StdErr);
        }

        private static void Split5(string raw, out string p1, out string p2, out string p3, out string p4, out string p5)
        {
            p1 = raw ?? string.Empty; p2 = p3 = p4 = p5 = string.Empty;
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
            p4 = rest.Substring(0, i5); p5 = rest.Substring(i5 + 12);
        }

        public void Dispose() => Disconnect();
    }
}
