using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace LinuxFWController
{
    public enum SshAuthKind { Password = 0, PrivateKey = 1 }
    public enum ExitRestoreBehavior { KeepChanges = 0, AskOnExit = 1, RestoreOriginalOnExit = 2 }
    public enum RemoteNetworkKind { None = 0, Loopback = 1, Local = 2, Internet = 3 }

    public sealed class SshHostProfile
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Name { get; set; } = "Linux Server";
        public string Host { get; set; } = string.Empty;
        public int Port { get; set; } = 22;
        public string Username { get; set; } = "root";
        public SshAuthKind AuthKind { get; set; } = SshAuthKind.Password;
        public string EncryptedPassword { get; set; } = string.Empty;
        public string PrivateKeyPath { get; set; } = string.Empty;
        public string EncryptedPassphrase { get; set; } = string.Empty;
        public bool UseSudo { get; set; } = true;
        public bool SudoSameAsSshPassword { get; set; } = true;
        public string EncryptedSudoPassword { get; set; } = string.Empty;
        public int ProtectedSshPort { get; set; } = 22;
        public bool UseJumpHost { get; set; }
        public string JumpHost { get; set; } = string.Empty;
        public int JumpPort { get; set; } = 22;
        public string JumpUsername { get; set; } = "root";
        public SshAuthKind JumpAuthKind { get; set; } = SshAuthKind.Password;
        public string JumpEncryptedPassword { get; set; } = string.Empty;
        public string JumpPrivateKeyPath { get; set; } = string.Empty;
        public string JumpEncryptedPassphrase { get; set; } = string.Empty;
        public string LastOsSummary { get; set; } = string.Empty;
        public DateTime LastConnectedUtc { get; set; } = DateTime.MinValue;
        public string Notes { get; set; } = string.Empty;
        public string TrustedHostKeyFingerprint { get; set; } = string.Empty;
        public string TrustedJumpHostKeyFingerprint { get; set; } = string.Empty;

        public override string ToString()
        {
            string label = string.IsNullOrWhiteSpace(Name) ? Host : $"{Name} ({Username}@{Host}:{Port})";
            if (UseJumpHost && !string.IsNullOrWhiteSpace(JumpHost)) label += $" [via {JumpHost}]";
            return string.IsNullOrWhiteSpace(Host) ? Name : label;
        }
    }

    // Matches Go linuxfw internal/model/types.go JSON schema
    public sealed class GranularRule
    {
        [JsonPropertyName("id")] public string Id { get; set; } = Guid.NewGuid().ToString("N");
        [JsonPropertyName("name")] public string? Name { get; set; }
        [JsonPropertyName("disabled")] public bool Disabled { get; set; }
        [JsonPropertyName("action")] public string Action { get; set; } = "Allow"; // Allow | Block
        [JsonPropertyName("direction")] public string Direction { get; set; } = "Out"; // In | Out | InOut
        [JsonPropertyName("protocol")] public string Protocol { get; set; } = "tcp"; // tcp | udp | tcpudp | any
        [JsonPropertyName("remoteAddresses")] public string? RemoteAddresses { get; set; }
        [JsonPropertyName("localPorts")] public string? LocalPorts { get; set; }
        [JsonPropertyName("remotePorts")] public string? RemotePorts { get; set; }
        [JsonPropertyName("interfaceName")] public string? InterfaceName { get; set; }
        [JsonPropertyName("rateLimit")] public string? RateLimit { get; set; }
        [JsonPropertyName("nativeBackend")] public string? NativeBackend { get; set; }
    }

    public sealed class AppException
    {
        [JsonPropertyName("id")] public string Id { get; set; } = Guid.NewGuid().ToString("N");
        [JsonPropertyName("subjectKind")] public string SubjectKind { get; set; } = "Executable"; // Executable | Wildcard | Service | User | Global
        [JsonPropertyName("target")] public string Target { get; set; } = string.Empty;
        [JsonPropertyName("expectedSha256")] public string? ExpectedSha256 { get; set; }
        [JsonPropertyName("policyKind")] public string PolicyKind { get; set; } = "UnrestrictedTcpUdp"; // HardBlock | OnlySpecifiedPorts | OutboundOnly | UnrestrictedTcpUdp | NoRestrictions | RuleList
        [JsonPropertyName("restrictToLan")] public bool RestrictToLan { get; set; }
        [JsonPropertyName("applyToChildren")] public bool ApplyToChildren { get; set; }
        [JsonPropertyName("outTcpPorts")] public string? OutTcpPorts { get; set; }
        [JsonPropertyName("outUdpPorts")] public string? OutUdpPorts { get; set; }
        [JsonPropertyName("inTcpPorts")] public string? InTcpPorts { get; set; }
        [JsonPropertyName("inUdpPorts")] public string? InUdpPorts { get; set; }
        [JsonPropertyName("rules")] public List<GranularRule>? Rules { get; set; }
        [JsonPropertyName("disabled")] public bool Disabled { get; set; }
        [JsonPropertyName("comment")] public string? Comment { get; set; }
        [JsonPropertyName("expiresAtUtc")] public DateTime? ExpiresAtUtc { get; set; }
    }

    public sealed class LanIpRule
    {
        [JsonPropertyName("id")] public string Id { get; set; } = Guid.NewGuid().ToString("N");
        [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
        [JsonPropertyName("address")] public string Address { get; set; } = string.Empty;
        [JsonPropertyName("protocol")] public string Protocol { get; set; } = "any";
        [JsonPropertyName("inboundAction")] public string InboundAction { get; set; } = "Default"; // Default | Allow | Block
        [JsonPropertyName("inboundPorts")] public string? InboundPorts { get; set; }
        [JsonPropertyName("outboundAction")] public string OutboundAction { get; set; } = "Default";
        [JsonPropertyName("outboundPorts")] public string? OutboundPorts { get; set; }
        [JsonPropertyName("note")] public string? Note { get; set; }
        [JsonPropertyName("nativeBackend")] public string? NativeBackend { get; set; }
        [JsonPropertyName("expiresAtUtc")] public DateTime? ExpiresAtUtc { get; set; }
    }

    public sealed class ScheduleRule
    {
        [JsonPropertyName("id")] public string Id { get; set; } = Guid.NewGuid().ToString("N");
        [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
        [JsonPropertyName("action")] public string Action { get; set; } = "Block"; // Allow | Block
        [JsonPropertyName("subjectKind")] public string SubjectKind { get; set; } = "Executable"; // Executable | Service | Global
        [JsonPropertyName("target")] public string Target { get; set; } = "*";
        [JsonPropertyName("direction")] public string Direction { get; set; } = "Out"; // In | Out | InOut
        [JsonPropertyName("protocol")] public string Protocol { get; set; } = "tcp";
        [JsonPropertyName("remoteAddresses")] public string? RemoteAddresses { get; set; }
        [JsonPropertyName("ports")] public string? Ports { get; set; }
        [JsonPropertyName("kind")] public string Kind { get; set; } = "RecurringDays"; // OnceRange | RecurringDays
        [JsonPropertyName("outsideBehavior")] public string OutsideBehavior { get; set; } = "Revert"; // Revert | Opposite
        [JsonPropertyName("startTimeUtc")] public DateTime? StartTimeUtc { get; set; }
        [JsonPropertyName("endTimeUtc")] public DateTime? EndTimeUtc { get; set; }
        [JsonPropertyName("startSeconds")] public int StartSeconds { get; set; } = 8 * 3600;
        [JsonPropertyName("endSeconds")] public int EndSeconds { get; set; } = 18 * 3600;
        [JsonPropertyName("daysMask")] public int DaysMask { get; set; } = 0x7F;
        [JsonPropertyName("utcOffsetMinutes")] public int? UtcOffsetMinutes { get; set; }
    }

    public sealed class DaemonBlocklistConfig
    {
        [JsonPropertyName("enableBlocklists")] public bool EnableBlocklists { get; set; } = true;
        [JsonPropertyName("enablePortBlocklist")] public bool EnablePortBlocklist { get; set; } = true;
        [JsonPropertyName("enableHostsBlocklist")] public bool EnableHostsBlocklist { get; set; } = true;
        [JsonPropertyName("customBlockedIps")] public string? CustomBlockedIps { get; set; }
        [JsonPropertyName("customBlockedPorts")] public string? CustomBlockedPorts { get; set; }
    }

    public sealed class AutoBanConfig
    {
        [JsonPropertyName("enabled")] public bool Enabled { get; set; }
        [JsonPropertyName("threshold")] public int Threshold { get; set; } = 15;
        [JsonPropertyName("windowSec")] public int WindowSec { get; set; } = 60;
        [JsonPropertyName("durationMins")] public int DurationMins { get; set; } = 30;
        [JsonPropertyName("allowBanLan")] public bool AllowBanLan { get; set; }
        [JsonPropertyName("whitelistIps")] public string? WhitelistIps { get; set; }
    }

    public sealed class WebhookConfig
    {
        [JsonPropertyName("enabled")] public bool Enabled { get; set; }
        [JsonPropertyName("url")] public string? Url { get; set; }
        [JsonPropertyName("alertOnAutoBan")] public bool AlertOnAutoBan { get; set; } = true;
        [JsonPropertyName("alertOnHashGuard")] public bool AlertOnHashGuard { get; set; } = true;
        [JsonPropertyName("alertOnPortScan")] public bool AlertOnPortScan { get; set; }
        [JsonPropertyName("minIntervalSec")] public int MinIntervalSec { get; set; } = 30;
    }

    public sealed class ConfigSnapshotInfo
    {
        [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
        [JsonPropertyName("sizeBytes")] public long SizeBytes { get; set; }
        [JsonPropertyName("modTime")] public DateTime ModTime { get; set; }
    }

    public sealed class PacketSimulateContext
    {
        [JsonPropertyName("direction")] public string Direction { get; set; } = "In";
        [JsonPropertyName("protocol")] public string Protocol { get; set; } = "TCP";
        [JsonPropertyName("isForwarded")] public bool IsForwarded { get; set; }
        [JsonPropertyName("localIp")] public string LocalIP { get; set; } = "0.0.0.0";
        [JsonPropertyName("localPort")] public int LocalPort { get; set; }
        [JsonPropertyName("remoteIp")] public string RemoteIP { get; set; } = string.Empty;
        [JsonPropertyName("remotePort")] public int RemotePort { get; set; }
        [JsonPropertyName("interfaceName")] public string InterfaceName { get; set; } = string.Empty;
        [JsonPropertyName("exePath")] public string ExePath { get; set; } = string.Empty;
        [JsonPropertyName("serviceUnit")] public string ServiceUnit { get; set; } = string.Empty;
        [JsonPropertyName("userName")] public string UserName { get; set; } = string.Empty;
    }

    public sealed class PacketSimulateResult
    {
        [JsonPropertyName("allow")] public bool Allow { get; set; }
        [JsonPropertyName("weight")] public int Weight { get; set; }
        [JsonPropertyName("reasonLabel")] public string ReasonLabel { get; set; } = string.Empty;
        [JsonPropertyName("matchedId")] public string MatchedID { get; set; } = string.Empty;
    }

    public sealed class DockerContainerRule
    {
        [JsonPropertyName("id")] public string Id { get; set; } = Guid.NewGuid().ToString("N");
        [JsonPropertyName("enabled")] public bool Enabled { get; set; } = true;
        [JsonPropertyName("containerName")] public string ContainerName { get; set; } = string.Empty;
        [JsonPropertyName("networkName")] public string? NetworkName { get; set; }
        [JsonPropertyName("address")] public string Address { get; set; } = string.Empty;
        [JsonPropertyName("outboundPolicy")] public string OutboundPolicy { get; set; } = "BlockInternet"; // AllowAll | BlockInternet | BlockAll
        [JsonPropertyName("allowRemoteIps")] public string? AllowRemoteIps { get; set; }
        [JsonPropertyName("blockRemoteIps")] public string? BlockRemoteIps { get; set; }
        [JsonPropertyName("note")] public string? Note { get; set; }
    }

    public sealed class DockerPortBinding
    {
        public string ContainerId { get; set; } = string.Empty;
        public string ContainerName { get; set; } = string.Empty;
        public string Image { get; set; } = string.Empty;
        public string Status { get; set; } = string.Empty;
        public string ContainerIP { get; set; } = string.Empty;
        public string NetworkName { get; set; } = string.Empty;
        public string HostIP { get; set; } = "0.0.0.0";
        public int HostPort { get; set; }
        public int ContainerPort { get; set; }
        public string Protocol { get; set; } = "tcp";
    }

    public sealed class LinuxFwServerConfig
    {
        private DaemonBlocklistConfig _blocklists = new();
        private AutoBanConfig _autoBan = new();
        private WebhookConfig _webhook = new();
        private List<AppException> _appExceptions = new();
        private List<LanIpRule> _lanRules = new();
        private List<DockerContainerRule> _dockerRules = new();
        private List<ScheduleRule> _schedules = new();

        [JsonPropertyName("mode")] public string Mode { get; set; } = "Normal"; // Normal | AllowOutgoing | BlockAll | LanOnly | Learning | Disabled
        [JsonPropertyName("protectedSshPort")] public int ProtectedSshPort { get; set; } = 22;
        [JsonPropertyName("allowLocalSubnet")] public bool AllowLocalSubnet { get; set; } = false;
        [JsonPropertyName("blockAllLanInbound")] public bool BlockAllLanInbound { get; set; }
        [JsonPropertyName("blockAllLanOutbound")] public bool BlockAllLanOutbound { get; set; }
        [JsonPropertyName("blockAllInternetInbound")] public bool BlockAllInternetInbound { get; set; }
        [JsonPropertyName("blockAllInternetOutbound")] public bool BlockAllInternetOutbound { get; set; }
        [JsonPropertyName("inboundInternetPolicy")] public string? InboundInternetPolicy { get; set; }
        [JsonPropertyName("inboundLanPolicy")] public string? InboundLanPolicy { get; set; }
        [JsonPropertyName("outboundInternetPolicy")] public string? OutboundInternetPolicy { get; set; }
        [JsonPropertyName("outboundLanPolicy")] public string? OutboundLanPolicy { get; set; }
        [JsonPropertyName("enableExeHashGuard")] public bool EnableExeHashGuard { get; set; }
        [JsonPropertyName("enablePortScanProtect")] public bool EnablePortScanProtect { get; set; } = true;
        [JsonPropertyName("enableRawSocketBlock")] public bool EnableRawSocketBlock { get; set; }
        [JsonPropertyName("icmpPingMode")] public string IcmpPingMode { get; set; } = "AllowAll"; // AllowAll | BlockInternet | BlockAll
        [JsonPropertyName("dockerDefaultOutbound")] public string? DockerDefaultOutbound { get; set; } // ""/AllowAll | BlockInternet | BlockAll
        [JsonPropertyName("blockedInterfaces")] public List<string>? BlockedInterfaces { get; set; }
        [JsonPropertyName("blocklists")] public DaemonBlocklistConfig Blocklists { get => _blocklists; set => _blocklists = value ?? new(); }
        [JsonPropertyName("autoBan")] public AutoBanConfig AutoBan { get => _autoBan; set => _autoBan = value ?? new(); }
        [JsonPropertyName("webhook")] public WebhookConfig Webhook { get => _webhook; set => _webhook = value ?? new(); }
        [JsonPropertyName("appExceptions")] public List<AppException> AppExceptions { get => _appExceptions; set => _appExceptions = value ?? new(); }
        [JsonPropertyName("lanRules")] public List<LanIpRule> LanRules { get => _lanRules; set => _lanRules = value ?? new(); }
        [JsonPropertyName("dockerRules")] public List<DockerContainerRule> DockerRules { get => _dockerRules; set => _dockerRules = value ?? new(); }
        [JsonPropertyName("schedules")] public List<ScheduleRule> Schedules { get => _schedules; set => _schedules = value ?? new(); }
        [JsonPropertyName("updatedAtUtc")] public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
    }

    public sealed class HostStatusSnapshot
    {
        private LinuxFwServerConfig _config = new();

        [JsonPropertyName("daemonVersion")] public string DaemonVersion { get; set; } = string.Empty;
        [JsonPropertyName("osPrettyName")] public string OSPrettyName { get; set; } = string.Empty;
        [JsonPropertyName("distroId")] public string DistroID { get; set; } = string.Empty;
        [JsonPropertyName("selinuxMode")] public string SELinuxMode { get; set; } = string.Empty;
        [JsonPropertyName("kernelVersion")] public string KernelVersion { get; set; } = string.Empty;
        [JsonPropertyName("mode")] public string Mode { get; set; } = "Normal";
        [JsonPropertyName("nfqueueActive")] public bool NfQueueActive { get; set; }
        [JsonPropertyName("nativeFirewall")] public string NativeFirewall { get; set; } = string.Empty;
        [JsonPropertyName("nativeTakenOver")] public bool NativeTakenOver { get; set; }
        [JsonPropertyName("ufwInstalled")] public bool UfwInstalled { get; set; }
        [JsonPropertyName("firewalldInstalled")] public bool FirewalldInstalled { get; set; }
        [JsonPropertyName("appExceptionsCount")] public int AppExceptionsCount { get; set; }
        [JsonPropertyName("lanRulesCount")] public int LanRulesCount { get; set; }
        [JsonPropertyName("schedulesCount")] public int SchedulesCount { get; set; }
        [JsonPropertyName("config")] public LinuxFwServerConfig Config { get => _config; set => _config = value ?? new(); }
    }

    internal static class FleetSyncHelper
    {
        public static void CopySelectedSections(
            LinuxFwServerConfig src,
            LinuxFwServerConfig dst,
            bool apps,
            bool lan,
            bool docker,
            bool blocklists,
            bool schedules,
            bool security,
            bool keepTargetSshAndMode = true)
        {
            if (!keepTargetSshAndMode)
            {
                dst.ProtectedSshPort = src.ProtectedSshPort;
                dst.Mode = src.Mode;
            }
            if (apps) dst.AppExceptions = Utils.DeepClone(src.AppExceptions);
            if (lan) dst.LanRules = Utils.DeepClone(src.LanRules);
            if (docker)
            {
                dst.DockerRules = Utils.DeepClone(src.DockerRules);
                dst.DockerDefaultOutbound = src.DockerDefaultOutbound;
            }
            if (blocklists) dst.Blocklists = Utils.DeepClone(src.Blocklists);
            if (schedules) dst.Schedules = Utils.DeepClone(src.Schedules);
            if (security)
            {
                dst.AutoBan = Utils.DeepClone(src.AutoBan);
                dst.Webhook = Utils.DeepClone(src.Webhook);
                dst.IcmpPingMode = src.IcmpPingMode;
                dst.AllowLocalSubnet = src.AllowLocalSubnet;
                dst.EnablePortScanProtect = src.EnablePortScanProtect;
                dst.EnableRawSocketBlock = src.EnableRawSocketBlock;
                dst.EnableExeHashGuard = src.EnableExeHashGuard;
                dst.BlockedInterfaces = src.BlockedInterfaces != null ? new List<string>(src.BlockedInterfaces) : null;
            }
        }
    }

    public sealed class BlockLogEntry
    {
        [JsonPropertyName("id")] public string Id { get; set; } = string.Empty;
        [JsonPropertyName("timestampUtc")] public DateTime TimestampUtc { get; set; }
        [JsonPropertyName("eventType")] public string EventType { get; set; } = "BLOCK";
        [JsonPropertyName("direction")] public string Direction { get; set; } = "Out";
        [JsonPropertyName("protocol")] public string Protocol { get; set; } = "TCP";
        [JsonPropertyName("interfaceName")] public string InterfaceName { get; set; } = string.Empty;
        [JsonPropertyName("localIp")] public string LocalIP { get; set; } = string.Empty;
        [JsonPropertyName("localPort")] public int LocalPort { get; set; }
        [JsonPropertyName("remoteIp")] public string RemoteIP { get; set; } = string.Empty;
        [JsonPropertyName("remotePort")] public int RemotePort { get; set; }
        [JsonPropertyName("network")] public string Network { get; set; } = string.Empty;
        [JsonPropertyName("pid")] public int PID { get; set; }
        [JsonPropertyName("ppid")] public int PPID { get; set; }
        [JsonPropertyName("exePath")] public string ExePath { get; set; } = string.Empty;
        [JsonPropertyName("processName")] public string ProcessName { get; set; } = string.Empty;
        [JsonPropertyName("serviceUnit")] public string ServiceUnit { get; set; } = string.Empty;
        [JsonPropertyName("userName")] public string UserName { get; set; } = string.Empty;
        [JsonPropertyName("commandLine")] public string CommandLine { get; set; } = string.Empty;
        [JsonPropertyName("reason")] public string Reason { get; set; } = string.Empty;

        [JsonIgnore] public int TargetRulePort => string.Equals(Direction, "In", StringComparison.OrdinalIgnoreCase) ? LocalPort : RemotePort;
        [JsonIgnore] public string DisplayApp => !string.IsNullOrEmpty(ExePath) ? ExePath : (!string.IsNullOrEmpty(ServiceUnit) ? ServiceUnit : ProcessName);
    }

    public sealed class RemoteConnectionRow
    {
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public string ProcessName { get; set; } = string.Empty;
        public string ExePath { get; set; } = string.Empty;
        public string ServiceUnit { get; set; } = string.Empty;
        public string Protocol { get; set; } = "TCP";
        public int LocalPort { get; set; }
        public string LocalAddress { get; set; } = string.Empty;
        public int RemotePort { get; set; }
        public string RemoteAddress { get; set; } = string.Empty;
        public RemoteNetworkKind Network { get; set; }
        public string Direction { get; set; } = "Out";
        public string State { get; set; } = string.Empty;
        public DateTime Timestamp { get; set; } = DateTime.Now;
        public string UserName { get; set; } = string.Empty;
        public string CommandLine { get; set; } = string.Empty;
        public long BytesSent { get; set; }
        public long BytesReceived { get; set; }
        public long SendBps { get; set; }
        public long RecvBps { get; set; }
        public double CpuPercent { get; set; }
        public long MemoryBytes { get; set; }
        public bool HasResourceStats { get; set; }
        public bool IsBlockedLog { get; set; }
        public string BlockedReason { get; set; } = string.Empty;
    }

    public sealed class RemoteNetInterfaceInfo
    {
        public string Name { get; set; } = string.Empty;
        public string State { get; set; } = string.Empty;
        public string Addresses { get; set; } = string.Empty;
        public long RxBytes { get; set; }
        public long TxBytes { get; set; }
        public long RxBps { get; set; }
        public long TxBps { get; set; }
    }

    public sealed class RemoteProcessMeta
    {
        public int Pid { get; set; }
        public int ParentPid { get; set; }
        public string User { get; set; } = string.Empty;
        public string UnitName { get; set; } = string.Empty;
        public string ExePath { get; set; } = string.Empty;
        public string CommandLine { get; set; } = string.Empty;
        public double CpuPercent { get; set; }
        public long MemoryBytes { get; set; }
        public bool HasResourceStats { get; set; }
    }

    public sealed class HistoryDayInfo
    {
        public string Date { get; set; } = string.Empty;
        public int Count { get; set; }
    }

    public sealed class BlocklistSubscription
    {
        public string Name { get; set; } = string.Empty;
        public string Url { get; set; } = string.Empty;
        public bool IsDomains { get; set; } = true;
        public bool Enabled { get; set; } = true;
        public DateTime LastUpdatedUtc { get; set; } = DateTime.MinValue;
        public int LastEntryCount { get; set; }
    }

    public sealed class AppConfig
    {
        private List<SshHostProfile> _hosts = new();
        private List<BlocklistSubscription> _subscriptions = new();
        private Dictionary<string, string> _connectionNotes = new();
        private List<string> _completedWizardHostIds = new();

        public string Language { get; set; } = "auto";
        public string UiTheme { get; set; } = "auto";
        public ExitRestoreBehavior ExitBehavior { get; set; } = ExitRestoreBehavior.RestoreOriginalOnExit;
        public string ActiveHostId { get; set; } = string.Empty;
        public List<SshHostProfile> Hosts { get => _hosts; set => _hosts = value ?? new(); }
        public List<BlocklistSubscription> Subscriptions { get => _subscriptions; set => _subscriptions = value ?? new(); }
        public int BlocklistSyncHours { get; set; } = 24;
        public Dictionary<string, string> ConnectionNotes { get => _connectionNotes; set => _connectionNotes = value ?? new(); }
        public bool NotifyOnBlockedInbound { get; set; } = false;
        public bool NotifyOnBlockedOutbound { get; set; } = true;
        public bool SuppressPopupsInFullscreen { get; set; } = true;
        public int HistoryRetentionDays { get; set; } = 30;
        public int ConnectionsBlockedLookbackSeconds { get; set; } = 300;
        public bool ConnectionsShowInternet { get; set; } = true;
        public bool ConnectionsShowLocal { get; set; } = true;
        public bool ConnectionsShowListen { get; set; } = true;
        public bool ConnectionsShowActive { get; set; } = true;
        public bool ConnectionsShowBlocked { get; set; } = true;
        public bool ConnectionsShowInbound { get; set; } = true;
        public bool ConnectionsShowOutbound { get; set; } = true;
        public bool ConnectionsProcessTree { get; set; } = false;
        public int ConnectionsRefreshSeconds { get; set; } = 3;
        public bool ConnectionsResolveDns { get; set; } = true;
        public bool ConnectionsCheckSignature { get; set; } = true;
        public bool AutoBackupOnChange { get; set; } = true;
        public bool AutoConnectLastHostOnStartup { get; set; } = false;
        public List<string> CompletedWizardHostIds { get => _completedWizardHostIds; set => _completedWizardHostIds = value ?? new(); }

        public SshHostProfile? GetActiveHost()
        {
            if (Hosts.Count == 0) return null;
            return Hosts.Find(h => string.Equals(h.Id, ActiveHostId, StringComparison.OrdinalIgnoreCase)) ?? Hosts[0];
        }
    }
}
