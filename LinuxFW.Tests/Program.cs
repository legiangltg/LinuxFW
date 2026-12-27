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
    }
}
