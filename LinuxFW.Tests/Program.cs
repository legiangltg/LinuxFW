using System;
using System.Collections.Generic;
using System.IO;
using LinuxFWController;

namespace LinuxFW.Tests
{
    internal static class Program
    {
        private static int Passed, Failed;

        private static void Assert(bool cond, string name)
        {
            if (cond) { Passed++; Console.WriteLine($"[PASS] {name}"); }
            else { Failed++; Console.WriteLine($"[FAIL] {name}"); }
        }

        private static int Main()
        {
            TestServerConfigJsonRoundTrip();
            TestParsersAndSsWithExe();
            TestPerAppDiagnosticsAndAlertFilter();
            TestPortRuleEditorHelper();
            TestBlocklistSyncHelpers();
            TestDockerAndGeoIpHelpers();
            TestHistoryAndSecurity();
            TestSshLargePayloadChunking();
            TestIpFamilyDisplayHelpers();
            TestProcessCpuRamAndHostSysStat();
            TestNativeUfwFirewalldManagement();

            Console.WriteLine();
            Console.WriteLine($"Summary: {Passed} passed, {Failed} failed.");
            return Failed == 0 ? 0 : 1;
        }

        private static void TestServerConfigJsonRoundTrip()
        {
            const string sampleJson = @"{
              ""daemonVersion"": ""1.0.0"",
              ""osPrettyName"": ""Oracle Linux Server 9.4"",
              ""distroId"": ""ol"",
              ""selinuxMode"": ""Enforcing"",
              ""mode"": ""Normal"",
              ""nfqueueActive"": true,
              ""nativeFirewall"": ""firewalld"",
              ""nativeTakenOver"": true,
              ""config"": {
                ""mode"": ""Normal"",
                ""protectedSshPort"": 22,
                ""allowLocalSubnet"": true,
                ""appExceptions"": [
                  { ""id"": ""a1"", ""subjectKind"": ""Executable"", ""target"": ""/usr/bin/curl"", ""policyKind"": ""OnlySpecifiedPorts"", ""outTcpPorts"": ""443"" }
                ]
              }
            }";
            var snap = Utils.DeserializeJson(sampleJson, new HostStatusSnapshot());
            Assert(snap.DistroID == "ol" && snap.SELinuxMode == "Enforcing" && snap.NfQueueActive && snap.NativeFirewall == "firewalld" && snap.NativeTakenOver, "Parse Go daemon HostStatusSnapshot with firewalld handover");
            Assert(snap.Config.AppExceptions.Count == 1 && snap.Config.AppExceptions[0].Target == "/usr/bin/curl", "Parse Go daemon AppExceptions list");
            Assert(new AppConfig().ExitBehavior == ExitRestoreBehavior.RestoreOriginalOnExit, "Default ExitBehavior is RestoreOriginalOnExit");
        }

        private static void TestParsersAndSsWithExe()
        {
            string ps = "101 1 root nginx.service nginx: worker\n202 101 www-data - /usr/bin/python3 app.py\n";
            string exes = "101 /usr/sbin/nginx (deleted)\n202 /usr/bin/python3.11\n";
            var map = LinuxParsers.ParsePsWithExe(ps, exes);
            Assert(map.Count == 2 && map[101].ExePath == "/usr/sbin/nginx" && map[101].UnitName == "nginx.service", "Parse ps + /proc/pid/exe trims (deleted)");
            Assert(map[202].ExePath == "/usr/bin/python3.11" && map[202].CommandLine.Contains("app.py"), "Parse child process ExePath and cmdline");

            string ss = "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n" +
                        "tcp ESTAB 0 0 172.16.10.54:54321 1.1.1.1:443 users:((\"curl\",pid=202,fd=5))\n" +
                        "\t cubic bytes_acked:1000 bytes_received:2000\n";
            var rows = LinuxParsers.ParseSsConnections(ss, map, null, 1.0, out _);
            Assert(rows.Count == 1 && rows[0].ExePath == "/usr/bin/python3.11" && rows[0].BytesReceived == 2000, "Parse ss ESTAB attaches ExePath & byte counts");

            string jlogs = "{\"id\":\"1\",\"eventType\":\"BLOCK\",\"direction\":\"Out\",\"protocol\":\"TCP\",\"remoteIp\":\"8.8.8.8\",\"remotePort\":443,\"exePath\":\"/usr/bin/curl\",\"processName\":\"curl\"}\n";
            var logs = LinuxParsers.ParseJsonLogs(jlogs);
            Assert(logs.Count == 1 && logs[0].ExePath == "/usr/bin/curl" && logs[0].TargetRulePort == 443, "Parse Go linuxfw JSONL block logs");
        }

        private static void TestPerAppDiagnosticsAndAlertFilter()
        {
            var cfg = new LinuxFwServerConfig { Mode = "Normal" };
            cfg.AppExceptions.Add(new AppException
            {
                SubjectKind = "Executable",
                Target = "/usr/bin/curl",
                PolicyKind = "RuleList",
                Rules = new List<GranularRule>
                {
                    new() { Action = "Allow", Direction = "Out", Protocol = "tcp", RemoteAddresses = "1.1.1.1", RemotePorts = "443" }
                }
            });

            var logMatch = new BlockLogEntry { Id = "m1", TimestampUtc = DateTime.UtcNow, EventType = "BLOCK", Direction = "Out", Protocol = "TCP", RemoteIP = "1.1.1.1", RemotePort = 443, ExePath = "/usr/bin/curl" };
            var logOtherIp = new BlockLogEntry { Id = "m2", TimestampUtc = DateTime.UtcNow, EventType = "BLOCK", Direction = "Out", Protocol = "TCP", RemoteIP = "8.8.8.8", RemotePort = 443, ExePath = "/usr/bin/curl" };

            Assert(LinuxRuleDiagnostics.IsMatchedByAllowRule(cfg, logMatch), "3-condition rule matches App + IP + Port");
            Assert(!LinuxRuleDiagnostics.IsMatchedByAllowRule(cfg, logOtherIp), "3-condition rule blocks mismatched remote IP");

            var seen = new HashSet<string>();
            var cd = new Dictionary<string, DateTime>();
            var picked = LinuxRuleDiagnostics.SelectAlertCandidate(new[] { logMatch, logOtherIp }, true, true, DateTime.UtcNow.AddMinutes(-1), seen, cd, DateTime.UtcNow, cfg);
            Assert(picked == logOtherIp, "SelectAlertCandidate skips already-allowed entry and picks blocked entry");
        }

        private static void TestPortRuleEditorHelper()
        {
            Assert(PortRuleHelper.IsValidPortSpec("80,443,8000-8090", allowStar: false), "Validate port list and range");
            Assert(!PortRuleHelper.IsValidPortSpec("90000", allowStar: false), "Reject out-of-range port");
            Assert(!PortRuleHelper.IsValidPortSpec("*", allowStar: false) && PortRuleHelper.IsValidPortSpec("*", allowStar: true), "Enforce allowStar flag");

            var cfg = new LinuxFwServerConfig();
            cfg.Blocklists.CustomBlockedPorts = "23,445";

            // Convert BLOCK_PORT "445" into granular Service rule
            PortRuleHelper.ApplyEdit(cfg, ("BLOCK_PORT", "445"), new PortRuleEditModel
            {
                IsKernelBlocklist = false,
                Action = "Allow",
                SubjectKind = "Service",
                Target = "nginx.service",
                Direction = "In",
                Protocol = "tcpudp",
                LocalPorts = "445,8443",
                RemoteAddresses = "LocalSubnet",
                InterfaceName = "ens33",
                Name = "Nginx LAN"
            });
            Assert(cfg.Blocklists.CustomBlockedPorts == "23", "Converting BLOCK_PORT removes old kernel block token");
            Assert(cfg.AppExceptions.Count == 1 && cfg.AppExceptions[0].Target == "nginx.service" && cfg.AppExceptions[0].Rules![0].InterfaceName == "ens33", "Converted rule creates granular Service rule with interface");

            // Check disabled GranularRule is skipped by LinuxRuleDiagnostics
            cfg.AppExceptions[0].Rules![0].Disabled = true;
            var udpProbe = new BlockLogEntry { Id = "u1", Direction = "In", Protocol = "UDP", LocalPort = 445, ServiceUnit = "nginx.service", RemoteIP = "192.168.1.5" };
            Assert(!LinuxRuleDiagnostics.IsMatchedByAllowRule(cfg, udpProbe), "Disabled GranularRule is skipped in diagnostics");
            cfg.AppExceptions[0].Rules![0].Disabled = false;
            Assert(LinuxRuleDiagnostics.IsMatchedByAllowRule(cfg, udpProbe), "Enabled tcpudp GranularRule matches UDP traffic");

            // Native backend inference & unsync prefix cleanup
            var ufwEx = new AppException
            {
                Id = "ufw-imported-global",
                SubjectKind = "Global",
                Target = "*",
                PolicyKind = "RuleList",
                Rules = new List<GranularRule>
                {
                    new() { Id = "ug1", Name = "[UFW] web", Action = "Allow", Direction = "In", Protocol = "tcp", LocalPorts = "8080" }
                }
            };
            Assert(PortRuleHelper.ResolveGranularNativeBackend(ufwEx, ufwEx.Rules[0]) == "ufw", "Infer UFW backend from legacy [UFW] name");
            var cfg2 = new LinuxFwServerConfig();
            cfg2.AppExceptions.Add(ufwEx);
            PortRuleHelper.ApplyEdit(cfg2, ("APP_GR", ufwEx.Id, "ug1"), new PortRuleEditModel
            {
                Action = "Allow",
                SubjectKind = "Global",
                Target = "*",
                Direction = "In",
                Protocol = "tcp",
                LocalPorts = "8080",
                NativeBackend = "",
                Name = "[UFW] web"
            });
            Assert(string.IsNullOrEmpty(cfg2.AppExceptions[0].Rules![0].NativeBackend) && cfg2.AppExceptions[0].Rules[0].Name == "web", "Unsyncing UFW clears NativeBackend and strips [UFW] tag");
        }

        private static void TestBlocklistSyncHelpers()
        {
            string added = BlocklistSyncHelper.AddDomainLine("", "https://ads.example.com/path", out bool dup1, out string dom);
            Assert(!dup1 && dom == "ads.example.com" && BlocklistSyncHelper.ContainsDomain(added, "ads.example.com"), "AddDomainLine extracts host from URL and adds 0.0.0.0 rule");

            BlocklistSyncHelper.AddDomainLine(added, "ads.example.com", out bool dup2, out _);
            Assert(dup2, "AddDomainLine detects duplicate domain case-insensitively");

            string baseEtc = "127.0.0.1 localhost\n";
            string enabledEtc = BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(baseEtc, added, true);
            Assert(BlocklistSyncHelper.ExtractCustomBlockSection(enabledEtc).Contains("ads.example.com"), "SpliceIntoRemoteEtcHosts writes & extracts marked blocklist section");

            string disabledEtc = BlocklistSyncHelper.SpliceIntoRemoteEtcHosts(enabledEtc, added, false);
            Assert(disabledEtc.Trim() == "127.0.0.1 localhost" && BlocklistSyncHelper.ExtractCustomBlockSection(disabledEtc) == "", "Disabling Hosts Blocklist cleanly strips blocklist section from /etc/hosts");

            Assert(BlocklistSyncHelper.TryNormalizePortsText("23, 445, 6000:6100", out string normPorts) && normPorts == "23,445,6000-6100", "Normalize custom blocked ports list and ranges");
            Assert(BlocklistSyncHelper.TryParseCustomIpsText("203.0.113.5\n198.51.100.0/24", out string normIps) && normIps == "203.0.113.5,198.51.100.0/24", "Validate and normalize custom blocked IP/CIDR lines");
            string builtIn = BlocklistSyncHelper.ReadBuiltInDefaultHosts();
            Assert(BlocklistSyncHelper.ParseDomainEntries(builtIn).Count > 5000, "Built-in default hosts blocklist contains >5,000 domains");
        }

        private static void TestDockerAndGeoIpHelpers()
        {
            string dockerOut = "a1b2c3|web-app|node:20|Up 2 hours|0.0.0.0:3005->3000/tcp, :::3005->3000/tcp\n" +
                               "d4e5f6|redis|redis:7|Up 2 hours|6379/tcp\n";
            var parsed = SshLinuxFwClient.ParseDockerPsLines(dockerOut);
            Assert(parsed.Count == 2 && parsed[0].HostPort == 3005 && parsed[0].ContainerPort == 3000 && parsed[0].Protocol == "tcp", "ParseDockerPsLines extracts host->container port mappings");

            var cidrs = BlocklistSyncHelper.ParseCidrs("# comment\n1.52.0.0/14\ninvalid_line\n14.160.0.0/11\n");
            Assert(cidrs.Count == 2 && cidrs[0] == "1.52.0.0/14", "GeoIpCountryDialog.ParseCidrs extracts valid IPv4 CIDRs");

            var rlCfg = new LinuxFwServerConfig();
            PortRuleHelper.ApplyEdit(rlCfg, null, new PortRuleEditModel
            {
                Action = "Allow",
                SubjectKind = "Global",
                Target = "*",
                Direction = "In",
                Protocol = "tcp",
                LocalPorts = "22",
                RateLimit = "6/30s",
                Name = "SSH Limit"
            });
            Assert(rlCfg.AppExceptions[0].Rules![0].RateLimit == "6/30s", "PortRuleHelper preserves RateLimit on Global Allow rule");

            string dockerWithNet = "a1b2c3|api|node:20|Up 1h|0.0.0.0:4000->4000/tcp\n===DOCKERNET===\na1b2c3d4e5f6|/api|app_net=172.18.0.5;\n";
            var netParsed = SshLinuxFwClient.ParseDockerPsLines(dockerWithNet);
            Assert(netParsed.Count == 1 && netParsed[0].NetworkName == "app_net" && netParsed[0].ContainerIP == "172.18.0.5", "ParseDockerPsLines attaches Docker bridge network & container IP");

            var jumpProf = new SshHostProfile { Name = "DB-Internal", Host = "10.0.5.10", UseJumpHost = true, JumpHost = "bastion.example.com" };
            Assert(jumpProf.ToString().Contains("[via bastion.example.com]"), "SshHostProfile displays Jump Host indicator");

            var srcFleet = new LinuxFwServerConfig
            {
                Mode = "BlockAll",
                ProtectedSshPort = 2222,
                IcmpPingMode = "BlockInternet",
                DockerRules = new List<DockerContainerRule> { new() { ContainerName = "db", Address = "172.18.0.5", OutboundPolicy = "BlockInternet" } }
            };
            var dstFleet = new LinuxFwServerConfig { Mode = "Normal", ProtectedSshPort = 22 };
            FleetSyncHelper.CopySelectedSections(srcFleet, dstFleet, apps: false, lan: false, docker: true, blocklists: false, schedules: false, security: true, keepTargetSshAndMode: true);
            Assert(dstFleet.ProtectedSshPort == 22 && dstFleet.Mode == "Normal" && dstFleet.IcmpPingMode == "BlockInternet" && dstFleet.DockerRules.Count == 1, "MultiHostFleetForm sync preserves target SSH port & Mode while syncing Docker/Ping policies");
        }

        private static void TestHistoryAndSecurity()
        {
            string enc = Utils.ProtectSecret("topsecret");
            Assert(Utils.UnprotectSecret(enc) == "topsecret", "DPAPI Protect/Unprotect round-trip");

            string tmp = "test-" + Guid.NewGuid().ToString("N");
            try
            {
                int added = RemoteHistoryStore.AppendUnique(tmp, new[]
                {
                    new BlockLogEntry { Id = "1", TimestampUtc = DateTime.UtcNow, Direction = "Out", Protocol = "TCP", RemoteIP = "1.1.1.1", RemotePort = 443, ExePath = "/usr/bin/curl" },
                    new BlockLogEntry { Id = "2", TimestampUtc = DateTime.UtcNow.AddDays(-50), Direction = "In", Protocol = "TCP", RemoteIP = "2.2.2.2", LocalPort = 8080, ExePath = "/usr/sbin/nginx" }
                });
                Assert(added == 2, "RemoteHistoryStore AppendUnique saves 2 records");
                Assert(RemoteHistoryStore.PruneOlderThanDays(tmp, 30) == 1, "RemoteHistoryStore PruneOlderThanDays removes old record");
            }
            finally
            {
                try { File.Delete(AppPaths.GetHistoryFilePath(tmp)); } catch { }
            }
        }

        private static void TestSshLargePayloadChunking()
        {
            string bigPayload = new string('A', 480_000);
            var chunks = new List<string>(SshLinuxFwClient.SplitIntoChunks(bigPayload, SshLinuxFwClient.Base64ChunkChars));
            Assert(chunks.Count == 20 && string.Concat(chunks) == bigPayload, "SplitIntoChunks splits 480KB payload losslessly into 20 chunks");
            bool allUnderLimit = true;
            foreach (string c in chunks)
            {
                if (c.Length > SshLinuxFwClient.Base64ChunkChars || c.Length >= 68536)
                {
                    allUnderLimit = false;
                    break;
                }
            }
            Assert(allUnderLimit && SshLinuxFwClient.InlineBase64ThresholdBytes * 4 / 3 < 68536, "Chunked and inline SSH exec payloads stay well below 68536-byte packet limit");
        }

        private static void TestIpFamilyDisplayHelpers()
        {
            var v4 = new DockerPortBinding { HostIP = "0.0.0.0", HostPort = 6379, ContainerPort = 6379, Protocol = "tcp" };
            var v6 = new DockerPortBinding { HostIP = "::", HostPort = 6379, ContainerPort = 6379, Protocol = "tcp" };
            Assert(Utils.FormatDockerPortDisplay(v4) == "[IPv4] 0.0.0.0:6379 -> 6379" && Utils.FormatDockerProtoDisplay(v4) == "tcp (IPv4)", "Docker IPv4 binding formatted with [IPv4] badge");
            Assert(Utils.FormatDockerPortDisplay(v6) == "[IPv6] [::]:6379 -> 6379" && Utils.FormatDockerProtoDisplay(v6) == "tcp (IPv6)", "Docker IPv6 binding formatted with [IPv6] badge");
            Assert(Utils.DescribeRuleIpFamily("*", "Global") == "IPv4+IPv6", "Wildcard port rule applies to IPv4+IPv6");
            Assert(Utils.DescribeRuleIpFamily("LocalSubnet", "Global") == "IPv4", "Global LocalSubnet rule expands to IPv4 RFC1918");
            Assert(Utils.DescribeRuleIpFamily("192.168.1.0/24, 2001:db8::/32", "Global") == "IPv4+IPv6", "Mixed v4/v6 RemoteAddresses detected as IPv4+IPv6");
            Assert(Utils.DescribeRuleIpFamily("fe80::/10", "Global") == "IPv6", "IPv6-only RemoteAddresses detected as IPv6");
        }

        private static void TestProcessCpuRamAndHostSysStat()
        {
            string psWithStats = "301 1 12.5 51200 root nginx.service /usr/sbin/nginx -g daemon off;\n302 301 0.0 1024 www-data - /usr/bin/python3 app.py\n";
            var map = LinuxParsers.ParsePsWithExe(psWithStats, "");
            Assert(map.Count == 2 && map[301].HasResourceStats && Math.Abs(map[301].CpuPercent - 12.5) < 0.01 && map[301].MemoryBytes == 51200L * 1024L && map[301].UnitName == "nginx.service",
                "ParsePsWithExe parses pcpu, rss, and unit name");
            Assert(map[302].HasResourceStats && map[302].MemoryBytes == 1024L * 1024L && map[302].CommandLine.Contains("app.py"),
                "ParsePsWithExe parses child process without unit");

            long prevTot = 1000, prevIdle = 700;
            string sysStat = "cpu  200 10 90 800 50 0 0 0 0 0\nMemTotal:        8000000 kB\nMemAvailable:    6000000 kB\n";
            LinuxParsers.ParseHostSysStat(sysStat, ref prevTot, ref prevIdle, out double cpuPct, out long memTot, out long memUsed);
            Assert(Math.Abs(cpuPct) < 0.01 && prevTot == 1150 && prevIdle == 850, "ParseHostSysStat updates CPU tick baseline");
            // total = 1150, idleAll = 850 -> dTotal = 150, dIdle = 150? Wait: 850-700=150 -> 0%, test active delta:
            string sysStat2 = "cpu  250 10 110 830 50 0 0 0 0 0\nMemTotal:        8000000 kB\nMemAvailable:    6000000 kB\n";
            LinuxParsers.ParseHostSysStat(sysStat2, ref prevTot, ref prevIdle, out double cpuPct2, out long memTot2, out long memUsed2);
            // total2 = 1250 (dTotal = 100), idleAll2 = 880 (dIdle = 30) -> busy = 70/100 = 70.0%
            Assert(Math.Abs(cpuPct2 - 70.0) < 0.01 && memTot2 == 8000000L * 1024L && memUsed2 == 2000000L * 1024L,
                "ParseHostSysStat calculates delta CPU% and MemTotal/MemUsed accurately");
        }

        private static void TestNativeUfwFirewalldManagement()
        {
            const string probe =
                "===OS===\nUbuntu 22.04.5 LTS|ubuntu\n5.15.0-100-generic\nAppArmor\n" +
                "===UFW===\nHAS_UFW=1\nStatus: active\n\n" +
                "[ 1] 22/tcp                     ALLOW IN    Anywhere\n" +
                "[ 2] 8080/tcp                   ALLOW IN    192.168.1.0/24\n" +
                "[ 3] Anywhere                   DENY IN     1.2.3.4\n" +
                "===UFW_ADDED===\n" +
                "ufw allow in from any to any port 22 proto tcp\n" +
                "ufw allow in from 192.168.1.0/24 to any port 8080 proto tcp\n" +
                "ufw deny in from 1.2.3.4 to any\n" +
                "===FWD===\nHAS_FWD=0\nFWD_ACTIVE=0\n";

            var res = NativeFirewallHelper.ParseProbeOutput(probe);
            Assert(res.Snapshot.DaemonVersion == "Native Only" && res.Snapshot.UfwInstalled && res.UfwActive && res.Snapshot.Mode == "Normal",
                "ParseProbeOutput detects active UFW in agentless Native Only mode");
            Assert(res.Snapshot.Config.AppExceptions.Count == 1 && res.Snapshot.Config.AppExceptions[0].Rules!.Count == 2 && res.Snapshot.Config.LanRules.Count == 1,
                "ParseProbeOutput parses UFW port rules and IP rules");

            var newCfg = Utils.DeepClone(res.Snapshot.Config);
            newCfg.AppExceptions[0].Rules!.RemoveAt(1); // remove 8080/tcp from 192.168.1.0/24
            newCfg.AppExceptions[0].Rules!.Add(new GranularRule { Action = "Allow", Direction = "In", Protocol = "tcp", LocalPorts = "443", RemoteAddresses = "*", NativeBackend = "ufw" });
            newCfg.LanRules.Add(new LanIpRule { Enabled = true, Address = "5.6.7.8", Protocol = "any", InboundAction = "Block", OutboundAction = "Default", NativeBackend = "ufw" });

            var cmds = NativeFirewallHelper.BuildDiffCommands(res.Snapshot.Config, newCfg, hasUfw: true, hasFwd: false, fwdActive: false, res.RawUfwAdded, "", "ufw");
            Assert(cmds.Exists(c => c.Contains("ufw --force delete") && c.Contains("8080"))
                && cmds.Exists(c => c.Contains("ufw") && c.Contains("443") && c.Contains("'tcp'"))
                && cmds.Exists(c => c.Contains("ufw") && c.Contains("'deny'") && c.Contains("5.6.7.8")),
                "BuildDiffCommands generates UFW delete & add commands without linuxfw agent");

            const string fwdProbe =
                "===OS===\nOracle Linux Server 9.4|ol\n5.15.0\nEnforcing\n" +
                "===UFW===\nHAS_UFW=0\n===UFW_ADDED===\n===FWD===\nHAS_FWD=1\nFWD_ACTIVE=1\nenabled\n" +
                "public (active)\n  services: ssh\n  ports: 8080/tcp\n  sources: 10.0.0.0/8\n  rich rules:\n";
            var fwdRes = NativeFirewallHelper.ParseProbeOutput(fwdProbe);
            Assert(fwdRes.Snapshot.FirewalldInstalled && fwdRes.FirewalldActive && fwdRes.Snapshot.Config.AppExceptions[0].Rules!.Count == 2 && fwdRes.Snapshot.Config.LanRules.Count == 1,
                "ParseProbeOutput parses firewalld services, ports, and sources");

            var fwdNew = Utils.DeepClone(fwdRes.Snapshot.Config);
            fwdNew.AppExceptions[0].Rules!.Add(new GranularRule { Action = "Block", Direction = "In", Protocol = "tcp", LocalPorts = "3306", RemoteAddresses = "*", NativeBackend = "firewalld" });
            var fwdCmds = NativeFirewallHelper.BuildDiffCommands(fwdRes.Snapshot.Config, fwdNew, hasUfw: false, hasFwd: true, fwdActive: true, "", fwdRes.RawFirewalldAll, "firewalld");
            Assert(fwdCmds.Exists(c => c.Contains("firewall-cmd --permanent") && c.Contains("--add-rich-rule=") && c.Contains("3306"))
                && fwdCmds[fwdCmds.Count - 1] == "firewall-cmd --reload",
                "BuildDiffCommands generates firewalld permanent rich-rule + reload");

            Assert(NativeFirewallHelper.RecommendNativeBackend("ubuntu") == "ufw" && NativeFirewallHelper.RecommendNativeBackend("ol") == "firewalld",
                "RecommendNativeBackend picks ufw for Ubuntu and firewalld for Oracle Linux");
            var enUfw = NativeFirewallHelper.BuildEnableCommands(hasUfw: true, hasFwd: false, sshPort: 2222);
            Assert(enUfw.Count == 2 && enUfw[0] == "ufw allow 2222/tcp" && enUfw[1] == "ufw --force enable",
                "BuildEnableCommands opens SSH port before enabling UFW");
            var instFwd = NativeFirewallHelper.BuildInstallAndEnableCommands("firewalld", sshPort: 22, enableAfterInstall: true);
            Assert(instFwd[0].Contains("install -y firewalld") && instFwd.Exists(c => c.Contains("systemctl start firewalld")) && instFwd.Exists(c => c.Contains("--add-service=ssh")),
                "BuildInstallAndEnableCommands installs firewalld, starts service, and keeps SSH open");

            // Clock skew test: Linux server timestamp behind Windows DateTime.UtcNow should still trigger alert when watermark starts at DateTime.MinValue
            var oldServerLog = new BlockLogEntry { Id = "skew1", TimestampUtc = new DateTime(2024, 6, 1, 12, 0, 0, DateTimeKind.Utc), EventType = "BLOCK", Direction = "Out", Protocol = "TCP", RemoteIP = "8.8.8.8", RemotePort = 443, ExePath = "/usr/bin/curl" };
            var pickedSkew = LinuxRuleDiagnostics.SelectAlertCandidate(new[] { oldServerLog }, true, true, DateTime.MinValue, new HashSet<string>(), new Dictionary<string, DateTime>(), DateTime.UtcNow);
            Assert(pickedSkew == oldServerLog, "SelectAlertCandidate triggers popup even when Linux server clock lags Windows clock");

            string escUfw = NativeFirewallHelper.EscapeRawShellArgs("allow in 80/tcp comment 'bad $(id)'");
            Assert(escUfw == "'allow' 'in' '80/tcp' 'comment' 'bad $(id)'", "EscapeRawShellArgs safely quotes UFW delete args");

            string tmpZip = Path.Combine(Path.GetTempPath(), "lfw-zipslip-" + Guid.NewGuid().ToString("N") + ".zip");
            string tmpOut = Path.Combine(Path.GetTempPath(), "lfw-zipout-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (var za = System.IO.Compression.ZipFile.Open(tmpZip, System.IO.Compression.ZipArchiveMode.Create))
                {
                    var e = za.CreateEntry("../../evil.txt");
                    using var sw = new StreamWriter(e.Open());
                    sw.Write("x");
                }
                bool blockedZipSlip = false;
                try { PortableBackupHelper.SafeExtractZipToDirectory(tmpZip, tmpOut); }
                catch (InvalidDataException) { blockedZipSlip = true; }
                Assert(blockedZipSlip, "SafeExtractZipToDirectory blocks Zip Slip path traversal entries");
            }
            finally
            {
                try { File.Delete(tmpZip); } catch { }
                try { if (Directory.Exists(tmpOut)) Directory.Delete(tmpOut, true); } catch { }
            }

            bool blockedScheme = false;
            try { BlocklistSyncHelper.DownloadTextAsync("file:///C:/Windows/win.ini").GetAwaiter().GetResult(); }
            catch (InvalidOperationException) { blockedScheme = true; }
            Assert(blockedScheme, "DownloadTextAsync rejects non-HTTP(S) URL schemes");

            // SSH TOFU Host Key pinning tests
            bool firstOk = SshLinuxFwClient.VerifyHostKeyTofu("", "ssh-ed25519:SHA256:abc", null, "1.2.3.4:22", out string fp1);
            Assert(firstOk && fp1 == "ssh-ed25519:SHA256:abc", "VerifyHostKeyTofu pins host key on first connection");
            bool matchOk = SshLinuxFwClient.VerifyHostKeyTofu(fp1, "ssh-ed25519:SHA256:abc", null, "1.2.3.4:22", out string fp2);
            Assert(matchOk && fp2 == fp1, "VerifyHostKeyTofu accepts matching pinned host key");
            bool mismatchBlocked = SshLinuxFwClient.VerifyHostKeyTofu(fp1, "ssh-ed25519:SHA256:EVIL", (_, _, _) => false, "1.2.3.4:22", out string fp3);
            Assert(!mismatchBlocked && fp3 == fp1, "VerifyHostKeyTofu rejects mismatched host key unless approved");
            bool mismatchApproved = SshLinuxFwClient.VerifyHostKeyTofu(fp1, "ssh-ed25519:SHA256:NEW", (_, _, _) => true, "1.2.3.4:22", out string fp4);
            Assert(mismatchApproved && fp4 == "ssh-ed25519:SHA256:NEW", "VerifyHostKeyTofu updates pinned key when user approves rotation");

            // Verify SSH.NET SFTP decimal-octal mode constants grant owner rwx/rw- and no group/other access
            var sftpAttrType = typeof(Renci.SshNet.SftpClient).Assembly.GetType("Renci.SshNet.Sftp.SftpFileAttributes")!;
            var sftpAttrCtor = sftpAttrType.GetConstructors(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance)[0];
            var ctorArgs = Array.ConvertAll(sftpAttrCtor.GetParameters(), p => p.ParameterType.IsValueType ? Activator.CreateInstance(p.ParameterType) : null);
            object sftpAttr = sftpAttrCtor.Invoke(ctorArgs);
            var setPerm = sftpAttrType.GetMethod("SetPermissions", new[] { typeof(short) })!;
            bool Prop(string n) => (bool)sftpAttrType.GetProperty(n)!.GetValue(sftpAttr)!;
            setPerm.Invoke(sftpAttr, new object[] { SshLinuxFwClient.SftpModeOwnerRwx });
            Assert(Prop("OwnerCanRead") && Prop("OwnerCanWrite") && Prop("OwnerCanExecute") && !Prop("GroupCanRead") && !Prop("OthersCanRead"), "SftpModeOwnerRwx grants owner rwx without stripping write/exec");
            setPerm.Invoke(sftpAttr, new object[] { SshLinuxFwClient.SftpModeOwnerRw });
            Assert(Prop("OwnerCanRead") && Prop("OwnerCanWrite") && !Prop("OwnerCanExecute") && !Prop("GroupCanRead") && !Prop("OthersCanRead"), "SftpModeOwnerRw grants owner rw-");

            // Native UFW app profile + quoted profile deletion & firewalld rich rule deletion tests
            string ufwAppProbe = "===OS===\nUbuntu 22.04|ubuntu\n5.15.0\nAppArmor\n===UFW===\nHAS_UFW=1\nStatus: active\n[ 1] Nginx Full ALLOW IN Anywhere\n[ 2] OpenSSH ALLOW IN Anywhere\n===UFW_ADDED===\nufw allow 'Nginx Full'\nufw allow OpenSSH\n===FWD===\nHAS_FWD=0\nFWD_ACTIVE=0\n";
            var appProbe = NativeFirewallHelper.ParseProbeOutput(ufwAppProbe);
            var appAfterDel = Utils.DeepClone(appProbe.Snapshot.Config);
            appAfterDel.AppExceptions.Clear();
            var delAppCmds = NativeFirewallHelper.BuildDiffCommands(appProbe.Snapshot.Config, appAfterDel, true, false, false, appProbe.RawUfwAdded, "", "ufw");
            Assert(delAppCmds.Exists(c => c.Contains("'Nginx Full'")) && delAppCmds.Exists(c => c.Contains("'OpenSSH'")), "BuildDiffCommands deletes UFW named application profiles cleanly");

            string fwdPortLanProbe = "===OS===\nOracle Linux 9|ol\n5.15\nEnforcing\n===UFW===\nHAS_UFW=0\n===UFW_ADDED===\n===FWD===\nHAS_FWD=1\nFWD_ACTIVE=1\nenabled\npublic (active)\n  services: ssh\n  ports:\n  sources:\n  rich rules:\n\trule family=\"ipv4\" source address=\"203.0.113.5\" port port=\"8080\" protocol=\"tcp\" drop\n";
            var fwdParsed = NativeFirewallHelper.ParseProbeOutput(fwdPortLanProbe);
            var fwdAfterDel = Utils.DeepClone(fwdParsed.Snapshot.Config);
            fwdAfterDel.AppExceptions.Clear();
            var delFwdCmds = NativeFirewallHelper.BuildDiffCommands(fwdParsed.Snapshot.Config, fwdAfterDel, false, true, true, "", fwdParsed.RawFirewalldAll, "firewalld");
            Assert(delFwdCmds.Exists(c => c.Contains("--remove-rich-rule=") && c.Contains("203.0.113.5")) && delFwdCmds[delFwdCmds.Count - 1] == "firewall-cmd --reload", "BuildDiffCommands removes firewalld rich rules and reloads");

            // Business-logic fields sync & serialization checks (AutoBan whitelist/AllowBanLan, Schedule UtcOffsetMinutes, DockerDefaultOutbound)
            var srcCfg = new LinuxFwServerConfig { DockerDefaultOutbound = "BlockInternet" };
            srcCfg.AutoBan.AllowBanLan = false;
            srcCfg.AutoBan.WhitelistIps = "203.0.113.10";
            srcCfg.Schedules.Add(new ScheduleRule { UtcOffsetMinutes = 420 });
            var dstCfg = new LinuxFwServerConfig();
            FleetSyncHelper.CopySelectedSections(srcCfg, dstCfg, apps: false, lan: false, docker: true, blocklists: false, schedules: true, security: true);
            Assert(dstCfg.DockerDefaultOutbound == "BlockInternet" && !dstCfg.AutoBan.AllowBanLan && dstCfg.AutoBan.WhitelistIps == "203.0.113.10" && dstCfg.Schedules[0].UtcOffsetMinutes == 420, "FleetSyncHelper preserves DockerDefaultOutbound, AutoBan Whitelist/AllowBanLan, and Schedule UtcOffsetMinutes");

            // Standalone UFW & firewalld helper tests
            string ufwSample = "===UFW_INST===\n1\n===UFW_STAT===\nStatus: active\nTo Action From\n-- ------ ----\n[ 1] 22/tcp ALLOW IN Anywhere # SSH\n[ 2] 8080/tcp DENY FWD Anywhere\n[ 3] 22/tcp (v6) ALLOW IN Anywhere (v6)\n===UFW_VERB===\nStatus: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), reject (routed)\n===UFW_ADDED===\n";
            var ufwParsed = StandaloneFirewallHelper.ParseUfwDetails(ufwSample);
            Assert(ufwParsed.Installed && ufwParsed.Active && ufwParsed.DefaultIncoming == "deny" && ufwParsed.DefaultRouted == "reject" && ufwParsed.Rules.Count == 3 && ufwParsed.Rules[2].IsV6, "ParseUfwDetails extracts defaults, rule numbers, FWD, and IPv6");
            var ufwDelCmds = StandaloneFirewallHelper.BuildUfwDeleteByNumbersCommands(new[] { 1, 3, 2 });
            Assert(ufwDelCmds.Count == 3 && ufwDelCmds[0] == "ufw --force delete 3" && ufwDelCmds[2] == "ufw --force delete 1", "BuildUfwDeleteByNumbersCommands orders deletes descending");
            string ufwRouteCmd = StandaloneFirewallHelper.BuildUfwAddCommand("deny", "route", "tcp", "", "172.17.0.2", "80", "", "docker block");
            Assert(ufwRouteCmd.StartsWith("ufw 'route' 'deny'") && ufwRouteCmd.Contains("'172.17.0.2'") && ufwRouteCmd.Contains("'80'"), "BuildUfwAddCommand supports UFW route rules for Docker");

            string fwdSample = "===FWD_INST===\n1\n===FWD_RUN===\n1\n===FWD_EN===\nenabled\n===FWD_DEF===\npublic\n===FWD_ACT===\npublic\n  interfaces: eth0\n===FWD_ZONES===\npublic docker trusted\n===FWD_LISTALL===\npublic (active)\n  target: default\n  interfaces: eth0\n  sources: 10.0.0.0/8\n  services: ssh http\n  ports: 8080/tcp\n  masquerade: yes\n  rich rules:\n\trule family=\"ipv4\" source address=\"203.0.113.9\" drop\ndocker (active)\n  target: ACCEPT\n===FWD_SVCS===\nssh http https\n";
            var fwdDet = StandaloneFirewallHelper.ParseFirewalldDetails(fwdSample);
            Assert(fwdDet.Installed && fwdDet.Running && fwdDet.DefaultZone == "public" && fwdDet.AllZones.Count == 3 && fwdDet.Zones["public"].Masquerade && fwdDet.Zones["public"].RichRules.Count == 1, "ParseFirewalldDetails extracts zones, masquerade, services, ports, and rich rules");
            string fwdCmd = StandaloneFirewallHelper.BuildFwdZoneOpCommand(true, "public", "--add-port=9090/tcp");
            Assert(fwdCmd.Contains("--permanent --zone='public'") && fwdCmd.EndsWith("&& firewall-cmd --reload"), "BuildFwdZoneOpCommand adds permanent zone rule and reloads");

            // Independent Inbound vs Outbound alert selection
            var inLog = new BlockLogEntry { Id = "in-1", TimestampUtc = DateTime.UtcNow, EventType = "BLOCK", Direction = "In", Protocol = "TCP", LocalPort = 8080, RemoteIP = "1.2.3.4", ExePath = "" };
            var outLog = new BlockLogEntry { Id = "out-1", TimestampUtc = DateTime.UtcNow.AddSeconds(1), EventType = "BLOCK", Direction = "Out", Protocol = "TCP", RemotePort = 443, RemoteIP = "8.8.8.8", ExePath = "/usr/bin/curl" };
            var pickedInOnly = LinuxRuleDiagnostics.SelectAlertCandidate(new[] { inLog, outLog }, true, false, DateTime.MinValue, new HashSet<string>(), new Dictionary<string, DateTime>(), DateTime.UtcNow);
            var pickedOutOnly = LinuxRuleDiagnostics.SelectAlertCandidate(new[] { inLog, outLog }, false, true, DateTime.MinValue, new HashSet<string>(), new Dictionary<string, DateTime>(), DateTime.UtcNow);
            Assert(pickedInOnly == inLog && pickedOutOnly == outLog, "SelectAlertCandidate isolates Inbound and Outbound alerts independently");
            var defCfg = new AppConfig();
            Assert(defCfg.ConnectionsShowInbound && defCfg.ConnectionsShowOutbound, "AppConfig enables independent Inbound & Outbound connection filters by default");

            // Strict default-deny & Startup Wizard helper tests
            var strictSrv = new LinuxFwServerConfig();
            Assert(!strictSrv.AllowLocalSubnet, "LinuxFwServerConfig defaults AllowLocalSubnet to false (strict deny-LAN default)");
            Assert(defCfg.CompletedWizardHostIds != null, "AppConfig initializes CompletedWizardHostIds");

            var optDnsOnly = new InitialSetupOptions
            {
                AllowLocalSubnet = false,
                AllowAdminSshIp = true,
                AllowSshDaemon = true,
                AllowStandardDns = true,
                AllowMdnsLlmnr = false,
                AllowNtp = true,
                AllowDhcp = false,
                AllowPackageManagers = false,
                CustomInboundTcpPorts = "80,443",
                CustomInboundUdpPorts = "51820",
                DockerDefaultOutbound = "BlockInternet",
                EnablePortBlocklist = true
            };
            InitialSetupHelper.ApplySelections(strictSrv, optDnsOnly, "172.16.10.25");
            var dnsRule = strictSrv.AppExceptions.Find(x => x.Id == "sys-dns-resolved");
            Assert(!strictSrv.AllowLocalSubnet && dnsRule != null && dnsRule.OutTcpPorts == "53,853" && dnsRule.OutUdpPorts == "53", "InitialSetupHelper enables standard DNS without mDNS/LLMNR when AllowMdnsLlmnr=false");
            Assert(strictSrv.LanRules.Exists(r => r.Address == "172.16.10.25") && strictSrv.AppExceptions.Exists(x => x.Id == "wizard-custom-in-ports") && strictSrv.DockerDefaultOutbound == "BlockInternet", "InitialSetupHelper creates Admin IP LAN rule, custom inbound ports, and Docker default policy");
            var readBack = InitialSetupHelper.ReadFromConfig(strictSrv);
            Assert(readBack.AllowSshDaemon && readBack.AllowStandardDns && !readBack.AllowMdnsLlmnr && readBack.AllowNtp && !readBack.AllowDhcp && readBack.CustomInboundTcpPorts == "80,443" && readBack.CustomInboundUdpPorts == "51820" && readBack.DockerDefaultOutbound == "BlockInternet", "InitialSetupHelper.ReadFromConfig round-trips TCP/UDP wizard selections");

            // Batch queued alert selection tests
            var bNow = DateTime.UtcNow;
            var batchLogs = new[]
            {
                new BlockLogEntry { Id = "b1", TimestampUtc = bNow.AddSeconds(-3), EventType = "BLOCK", Direction = "Out", Protocol = "TCP", RemotePort = 443, RemoteIP = "1.1.1.1", ExePath = "/usr/bin/curl" },
                new BlockLogEntry { Id = "b2", TimestampUtc = bNow.AddSeconds(-2), EventType = "BLOCK", Direction = "Out", Protocol = "TCP", RemotePort = 443, RemoteIP = "1.1.1.1", ExePath = "/usr/bin/curl" },
                new BlockLogEntry { Id = "b3", TimestampUtc = bNow.AddSeconds(-1), EventType = "BLOCK", Direction = "Out", Protocol = "TCP", RemotePort = 80, RemoteIP = "9.9.9.9", ExePath = "/usr/bin/wget" },
                new BlockLogEntry { Id = "b4", TimestampUtc = bNow, EventType = "BLOCK", Direction = "In", Protocol = "TCP", LocalPort = 8080, RemoteIP = "45.33.1.2", ExePath = "" }
            };
            var batch = LinuxRuleDiagnostics.SelectAlertBatch(batchLogs, true, true, DateTime.MinValue, new HashSet<string>(), new Dictionary<string, DateTime>(), bNow, null, 8);
            Assert(batch.Count == 3 && batch[0].Id == "b4" && batch[1].Id == "b3" && batch[2].Id == "b2", "SelectAlertBatch queues multiple distinct IN/OUT alerts newest-first while deduplicating identical keys");

            // Null-slice JSON from Go / legacy configs must not trigger ArgumentNullException("source")
            string nullSlicesJson = @"{""mode"":""Normal"",""config"":{""appExceptions"":null,""lanRules"":null,""dockerRules"":null,""schedules"":null,""blocklists"":null}}";
            var parsedNullSnap = Utils.DeserializeJson(nullSlicesJson, new HostStatusSnapshot());
            var nullWizardOpts = InitialSetupHelper.ReadFromConfig(parsedNullSnap.Config);
            Assert(parsedNullSnap.Config.AppExceptions != null && parsedNullSnap.Config.LanRules != null && !nullWizardOpts.AllowSshDaemon, "Null JSON collections normalize cleanly without ArgumentNullException in ReadFromConfig");

            // LAN Network Manager (subnets, ARP neighbors, special presets) tests
            Assert(LanNetworkHelper.TryComputeNetworkCidr("172.16.10.54/24", out string net4, out bool v64) && net4 == "172.16.10.0/24" && !v64, "TryComputeNetworkCidr computes IPv4 subnet CIDR accurately");
            Assert(LanNetworkHelper.TryComputeNetworkCidr("fd00:10::54/64", out string net6, out bool v66) && net6 == "fd00:10::/64" && v66, "TryComputeNetworkCidr computes IPv6 ULA subnet CIDR accurately");
            var subnets = LanNetworkHelper.ExtractSubnets(new[]
            {
                new RemoteNetInterfaceInfo { Name = "lo", State = "UP", Addresses = "127.0.0.1/8 ::1/128" },
                new RemoteNetInterfaceInfo { Name = "eth0", State = "UP", Addresses = "172.16.10.54/24 fe80::1/64" }
            });
            Assert(subnets.Count == 1 && subnets[0].NetworkCidr == "172.16.10.0/24", "ExtractSubnets filters loopback/link-local and computes LAN subnet");
            string neighSample = "172.16.10.143 dev eth0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n127.0.0.1 dev lo lladdr 00:00:00:00:00:00 PERMANENT\nfe80::2 dev eth0 lladdr 11:22:33:44:55:66 STALE\n";
            var devs = LanNetworkHelper.ParseIpNeighborsAndMerge(neighSample, new[]
            {
                new RemoteConnectionRow { RemoteAddress = "172.16.10.143", LocalPort = 10050, Protocol = "TCP", Direction = "In", Network = RemoteNetworkKind.Local, ProcessName = "zabbix_agentd" }
            });
            Assert(devs.Count == 1 && devs[0].IpAddress == "172.16.10.143" && devs[0].MacAddress == "aa:bb:cc:dd:ee:01" && devs[0].ActivePortsSummary.Contains("10050"), "ParseIpNeighborsAndMerge extracts LAN ARP neighbors and merges active ss ports");
            var lanSrv = new LinuxFwServerConfig();
            lanSrv.Blocklists.CustomBlockedPorts = BlocklistSyncHelper.DefaultMalwarePorts;
            LanNetworkHelper.ApplySpecialPresets(lanSrv, new[] { "lan-special-smb", "lan-special-monitoring" }, 2222, enableLanOnlyPing: true);
            string keptPorts = lanSrv.Blocklists.CustomBlockedPorts ?? string.Empty;
            Assert(LanNetworkHelper.IsSpecialPresetEnabled(lanSrv, "lan-special-smb") && lanSrv.IcmpPingMode == "BlockInternet" && !keptPorts.Contains("445") && keptPorts.Contains("31337"), "ApplySpecialPresets creates LocalSubnet SMB/Monitoring rules, sets LAN-only Ping, and reconciles SMB ports from blocklist");
            var lanNullBlk = new LinuxFwServerConfig();
            LanNetworkHelper.ApplySpecialPresets(lanNullBlk, new[] { "lan-special-smb" }, 22, enableLanOnlyPing: false);
            Assert(LanNetworkHelper.IsSpecialPresetEnabled(lanNullBlk, "lan-special-smb"), "ApplySpecialPresets handles null CustomBlockedPorts cleanly");

            // Connection forensics (rDNS & binary signature/SHA-256) tests
            var defConnCfg = new AppConfig();
            Assert(defConnCfg.ConnectionsResolveDns && defConnCfg.ConnectionsCheckSignature, "AppConfig enables rDNS and binary signature inspection by default");
            string getentSample = "172.16.10.143   zabbix-srv.internal zabbix\n8.8.8.8         dns.google\n127.0.0.1       localhost\n";
            var rdnsMap = ConnectionForensicsHelper.ParseGetentHostsOutput(getentSample);
            Assert(rdnsMap["172.16.10.143"] == "zabbix-srv.internal" && rdnsMap["8.8.8.8"] == "dns.google", "ParseGetentHostsOutput resolves hostnames per IP cleanly");
            Assert(!ConnectionForensicsHelper.ShouldResolveIp("127.0.0.1") && !ConnectionForensicsHelper.ShouldResolveIp("0.0.0.0") && ConnectionForensicsHelper.ShouldResolveIp("172.16.10.143"), "ShouldResolveIp skips unspecified/loopback addresses");
            string sigSample = "SIG|/usr/sbin/sshd|deadbeef1234567890|Signed|openssh-server\nSIG|/tmp/evil|cafe0011223344|Tampered|curl\nSIG|/usr/local/bin/custom|abcdef9876543210|Custom|\n";
            var sigMap = ConnectionForensicsHelper.ParseBinaryTrustOutput(sigSample);
            Assert(sigMap.Count == 3 && sigMap["/usr/sbin/sshd"].PackageName == "openssh-server" && sigMap["/tmp/evil"].VerifyState == "Tampered", "ParseBinaryTrustOutput parses SHA-256, package signature state, and package name");
            Assert(sigMap["/usr/local/bin/custom"].FormatColumnText("differenthash").Contains("HASH") || sigMap["/usr/local/bin/custom"].FormatColumnText("differenthash").Contains("TAMPERED"), "BinaryTrustInfo detects HashGuard SHA-256 mismatch");

            // Docker Host Port: Allow Specific IP(s) Only + Block others
            Assert(DockerPortPolicyHelper.TryNormalizeIpOrCidrList("172.16.10.143, 192.168.1.0/24", out string normIps) && normIps == "172.16.10.143,192.168.1.0/24", "TryNormalizeIpOrCidrList validates and normalizes IP/CIDR list");
            Assert(!DockerPortPolicyHelper.TryNormalizeIpOrCidrList("not-an-ip", out _), "TryNormalizeIpOrCidrList rejects invalid IP input");
            var docCfg = new LinuxFwServerConfig();
            var docBinding = new DockerPortBinding { ContainerName = "web", HostPort = 7655, ContainerPort = 80, Protocol = "tcp" };
            DockerPortPolicyHelper.ApplyDockerPortPolicyToConfig(docCfg, docBinding, "SpecificIps", "", "172.16.10.143");
            string docState = DockerPortPolicyHelper.DescribeDockerPortState(docCfg, 7655, "tcp", out bool docBlk, out bool docAllow);
            Assert(docAllow && !docBlk && docState == "Only IP: 172.16.10.143", "ApplyDockerPortPolicyToConfig SpecificIps creates narrow Allow + wildcard Block and reports Only IP state");

            // Directional Master Block Flags & DirectionalRuleHelper
            var dirCfg = new LinuxFwServerConfig
            {
                BlockAllLanInbound = true,
                BlockAllInternetOutbound = true
            };
            Assert(dirCfg.BlockAllLanInbound && !dirCfg.BlockAllLanOutbound && !dirCfg.BlockAllInternetInbound && dirCfg.BlockAllInternetOutbound,
                "LinuxFwServerConfig stores independent Inbound/Outbound LAN & Internet master block flags");

            Assert(DirectionalRuleHelper.ComputeConditionKind("Executable", "/usr/bin/curl", "*", "*") == "App", "ComputeConditionKind App only");
            Assert(DirectionalRuleHelper.ComputeConditionKind("Global", "*", "192.168.1.50", "*") == "IP", "ComputeConditionKind IP only");
            Assert(DirectionalRuleHelper.ComputeConditionKind("Global", "*", "*", "8080") == "Port", "ComputeConditionKind Port only");
            Assert(DirectionalRuleHelper.ComputeConditionKind("Executable", "/usr/bin/curl", "10.0.0.5", "443") == "App+IP+Port", "ComputeConditionKind App+IP+Port");

            DirectionalRuleHelper.ApplyUnifiedRule(dirCfg, new UnifiedRuleSpec
            {
                Direction = "In",
                Action = "Allow",
                SubjectKind = "Global",
                SubjectTarget = "*",
                IpOrSubnet = "172.16.10.143",
                Protocol = "tcp",
                Ports = "*",
                Disabled = false
            });
            DirectionalRuleHelper.ApplyUnifiedRule(dirCfg, new UnifiedRuleSpec
            {
                Direction = "Out",
                Action = "Block",
                SubjectKind = "Executable",
                SubjectTarget = "/usr/bin/curl",
                IpOrSubnet = "1.1.1.1",
                Protocol = "tcp",
                Ports = "443",
                Disabled = false
            });
            DirectionalRuleHelper.ApplyUnifiedRule(dirCfg, new UnifiedRuleSpec
            {
                Direction = "In",
                Action = "Allow",
                SubjectKind = "Global",
                SubjectTarget = "*",
                IpOrSubnet = "*",
                Protocol = "tcp",
                Ports = "8080",
                Disabled = false
            });

            var inRows = DirectionalRuleHelper.ExtractRulesForDirection(dirCfg, "In");
            var outRows = DirectionalRuleHelper.ExtractRulesForDirection(dirCfg, "Out");
            Assert(inRows.Count == 2 && outRows.Count == 1, "ExtractRulesForDirection splits Inbound and Outbound rules cleanly");
            Assert(outRows[0].ConditionKind == "App+IP+Port", "ExtractRulesForDirection labels App+IP+Port combined rule accurately");

            DirectionalRuleHelper.ToggleEnabled(dirCfg, inRows[0]);
            Assert(DirectionalRuleHelper.ExtractRulesForDirection(dirCfg, "In").Exists(r => r.Disabled), "ToggleEnabled flips directional rule state");

            DirectionalRuleHelper.ToggleAllowBlock(dirCfg, outRows[0]);
            Assert(DirectionalRuleHelper.ExtractRulesForDirection(dirCfg, "Out")[0].Action == "Allow", "ToggleAllowBlock flips directional rule action");

            DirectionalRuleHelper.DeleteRule(dirCfg, inRows[0]);
            Assert(DirectionalRuleHelper.ExtractRulesForDirection(dirCfg, "In").Count == 1, "DeleteRule removes targeted directional rule");

            // Docker integration inside Inbound Rules & Outbound Rules
            Assert(DirectionalRuleHelper.ComputeConditionKind("Docker", "web (172.17.0.2)", "*", "*") == "Docker", "ComputeConditionKind Docker");
            var dDirCfg = new LinuxFwServerConfig { DockerDefaultOutbound = "BlockInternet" };
            DirectionalRuleHelper.ApplyUnifiedRule(dDirCfg, new UnifiedRuleSpec
            {
                Direction = "Out",
                Action = "Block",
                SubjectKind = "Docker",
                SubjectTarget = "web (172.17.0.2)",
                IpOrSubnet = "Internet",
                Protocol = "any",
                Ports = "*"
            });
            DirectionalRuleHelper.ApplyUnifiedRule(dDirCfg, new UnifiedRuleSpec
            {
                Direction = "Out",
                Action = "Block",
                SubjectKind = "Docker",
                SubjectTarget = "isolated (172.17.0.3)",
                IpOrSubnet = "*",
                Protocol = "any",
                Ports = "*"
            });
            DirectionalRuleHelper.ApplyUnifiedRule(dDirCfg, new UnifiedRuleSpec
            {
                Direction = "In",
                Action = "Allow",
                SubjectKind = "Docker",
                SubjectTarget = "web (172.17.0.2)",
                IpOrSubnet = "172.16.10.143",
                Protocol = "tcp",
                Ports = "7655"
            });

            var dInRows = DirectionalRuleHelper.ExtractRulesForDirection(dDirCfg, "In");
            var dOutRows = DirectionalRuleHelper.ExtractRulesForDirection(dDirCfg, "Out");
            Assert(dInRows.Exists(r => r.SourceKind == RuleSourceKind.GranularRule && r.Ports == "7655" && r.RemoteAddresses == "172.16.10.143"),
                "Docker host-port rule with specific IP extracts into Inbound Rules");
            Assert(dInRows.Exists(r => r.SourceKind == RuleSourceKind.DockerContainer && r.DisplayName.Contains("isolated")),
                "Docker BlockAll container rule also extracts into Inbound Rules");
            Assert(!dInRows.Exists(r => r.SourceKind == RuleSourceKind.DockerContainer && r.DisplayName.Contains("web")),
                "Docker BlockInternet container rule stays Outbound-only");
            Assert(dOutRows.Count == 3 && dOutRows.Exists(r => r.SourceKind == RuleSourceKind.DockerDefault),
                "Outbound Rules includes both DockerContainer rules and DockerDefault policy");

            var webOut = dOutRows.Find(r => r.SourceKind == RuleSourceKind.DockerContainer && r.DisplayName.Contains("web"))!;
            DirectionalRuleHelper.ToggleEnabled(dDirCfg, webOut);
            Assert(!dDirCfg.DockerRules.Find(x => x.ContainerName == "web")!.Enabled, "ToggleEnabled toggles DockerContainerRule");
            DirectionalRuleHelper.ToggleAllowBlock(dDirCfg, webOut);
            Assert(dDirCfg.DockerRules.Find(x => x.ContainerName == "web")!.OutboundPolicy == "AllowAll", "ToggleAllowBlock flips DockerContainerRule policy");
            DirectionalRuleHelper.DeleteRule(dDirCfg, webOut);
            Assert(!dDirCfg.DockerRules.Exists(x => x.ContainerName == "web"), "DeleteRule removes DockerContainerRule");

            // Strict separation between LAN vs Public Internet IP classification
            Assert(Utils.IsLanAddressSpec("LocalSubnet") && Utils.IsLanAddressSpec("192.168.1.5") && Utils.IsLanAddressSpec("172.16.10.143") && Utils.IsLanAddressSpec("fe80::/10"),
                "IsLanAddressSpec identifies LocalSubnet, RFC1918, and IPv6 link-local as LAN");
            Assert(!Utils.IsLanAddressSpec("8.8.8.8") && !Utils.IsLanAddressSpec("1.1.1.0/24") && !Utils.IsLanAddressSpec("*"),
                "IsLanAddressSpec keeps public Internet CIDRs and wildcards separate from LAN");

            // Docker Host-Port multi-IP Allow & Block + Container multi-IP Allow/Block
            var dMultiCfg = new LinuxFwServerConfig();
            var dMultiBind = new DockerPortBinding { ContainerName = "api", HostPort = 9000, ContainerPort = 80, Protocol = "tcp" };
            DockerPortPolicyHelper.ApplyDockerPortPolicyToConfig(dMultiCfg, dMultiBind, "AllowAll", "");
            DockerPortPolicyHelper.ApplyDockerPortPolicyToConfig(dMultiCfg, dMultiBind, "BlockIps", "", "45.1.2.3,45.1.2.4");
            DockerPortPolicyHelper.ApplyDockerPortPolicyToConfig(dMultiCfg, dMultiBind, "AddAllowIps", "", "172.16.10.143,172.16.10.144");
            string multiDesc = DockerPortPolicyHelper.DescribeDockerPortState(dMultiCfg, 9000, "tcp", out bool mBlk, out bool mAllow);
            Assert(mBlk && mAllow && multiDesc.Contains("45.1.2.3") && multiDesc.Contains("172.16.10.143"),
                "DockerPortPolicyHelper supports combined AddAllowIps and BlockIps on host port");

            dMultiCfg.DockerRules.Add(new DockerContainerRule
            {
                ContainerName = "worker",
                Address = "172.17.0.9",
                OutboundPolicy = "BlockInternet",
                AllowRemoteIps = "1.1.1.1,8.8.8.8",
                BlockRemoteIps = "192.168.1.99"
            });
            var mOutRows = DirectionalRuleHelper.ExtractRulesForDirection(dMultiCfg, "Out");
            Assert(mOutRows.Exists(r => r.RemoteAddresses == "1.1.1.1,8.8.8.8" && r.Action == "Allow")
                && mOutRows.Exists(r => r.RemoteAddresses == "192.168.1.99" && r.Action == "Block")
                && mOutRows.Exists(r => r.RemoteAddresses == "Internet (Non-LAN)" && r.Action == "Block"),
                "DirectionalRuleHelper extracts Docker container AllowRemoteIps, BlockRemoteIps, and LAN-Only rules");

            // Unified Edit round-trip: LanIpRule -> BuildEditSpec -> add Port -> UpdateExistingRule converts to GranularRule
            var editCfg = new LinuxFwServerConfig();
            DirectionalRuleHelper.ApplyUnifiedRule(editCfg, new UnifiedRuleSpec
            {
                Direction = "In",
                Action = "Allow",
                SubjectKind = "Global",
                SubjectTarget = "*",
                IpOrSubnet = "172.16.10.143",
                Protocol = "tcp",
                Ports = "*"
            });
            var origRow = DirectionalRuleHelper.ExtractRulesForDirection(editCfg, "In")[0];
            var spec = DirectionalRuleHelper.BuildEditSpec(editCfg, origRow)!;
            Assert(spec.IpOrSubnet == "172.16.10.143" && spec.Ports == "*", "BuildEditSpec extracts exact UnifiedRuleSpec from LanIpRule");
            spec.Ports = "7655";
            DirectionalRuleHelper.UpdateExistingRule(editCfg, origRow, spec);
            var afterEdit = DirectionalRuleHelper.ExtractRulesForDirection(editCfg, "In");
            Assert(afterEdit.Count == 1 && afterEdit[0].ConditionKind == "IP+Port" && afterEdit[0].Ports == "7655",
                "UpdateExistingRule cleanly updates and converts rule condition shape");

            // InOut port rule must split into In (LocalPorts) + Out (RemotePorts) without setting both on one rule
            var ioCfg = new LinuxFwServerConfig();
            DirectionalRuleHelper.ApplyUnifiedRule(ioCfg, new UnifiedRuleSpec
            {
                Direction = "InOut",
                Action = "Allow",
                SubjectKind = "Global",
                SubjectTarget = "*",
                IpOrSubnet = "*",
                Protocol = "tcp",
                Ports = "80,443"
            });
            var ioRules = ioCfg.AppExceptions[0].Rules!;
            var inSplit = ioRules.Find(r => r.Direction == "In")!;
            var outSplit = ioRules.Find(r => r.Direction == "Out")!;
            Assert(ioRules.Count == 2 && inSplit.LocalPorts == "80,443" && inSplit.RemotePorts == null && outSplit.RemotePorts == "80,443" && outSplit.LocalPorts == null,
                "InOut port rule splits cleanly into In(LocalPorts) and Out(RemotePorts)");

            // 3-state Directional Zone Policies (BlockWithExceptions vs BlockAll vs AllowAll)
            var zpCfg = new LinuxFwServerConfig();
            var defZp = ZonePolicyHelper.Resolve(zpCfg);
            Assert(defZp.InboundInternet == ZonePolicyHelper.BlockWithExceptions
                && defZp.InboundLan == ZonePolicyHelper.BlockWithExceptions
                && defZp.OutboundInternet == ZonePolicyHelper.BlockWithExceptions
                && defZp.OutboundLan == ZonePolicyHelper.BlockWithExceptions,
                "ZonePolicyHelper.Resolve defaults all 4 zones to BlockWithExceptions");

            ZonePolicyHelper.Apply(zpCfg,
                ZonePolicyHelper.BlockWithExceptions,
                ZonePolicyHelper.AllowAll,
                ZonePolicyHelper.BlockAll,
                ZonePolicyHelper.BlockWithExceptions);
            var appliedZp = ZonePolicyHelper.Resolve(zpCfg);
            Assert(appliedZp.InboundInternet == ZonePolicyHelper.BlockWithExceptions
                && appliedZp.InboundLan == ZonePolicyHelper.AllowAll
                && appliedZp.OutboundInternet == ZonePolicyHelper.BlockAll
                && appliedZp.OutboundLan == ZonePolicyHelper.BlockWithExceptions
                && !zpCfg.BlockAllInternetInbound && !zpCfg.BlockAllLanInbound && zpCfg.BlockAllInternetOutbound && !zpCfg.AllowLocalSubnet,
                "ZonePolicyHelper.Apply updates 3-state policies and synchronizes legacy flags");
        }
    }
}
