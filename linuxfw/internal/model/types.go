package model

import (
	"strings"
	"time"
)

type FirewallMode string

const (
	ModeNormal        FirewallMode = "Normal"
	ModeAllowOutgoing FirewallMode = "AllowOutgoing"
	ModeBlockAll      FirewallMode = "BlockAll"
	ModeLanOnly       FirewallMode = "LanOnly"
	ModeLearning      FirewallMode = "Learning"
	ModeDisabled      FirewallMode = "Disabled"
)

type Direction string

const (
	DirIn    Direction = "In"
	DirOut   Direction = "Out"
	DirInOut Direction = "InOut"
)

type RuleAction string

const (
	ActionAllow RuleAction = "Allow"
	ActionBlock RuleAction = "Block"
)

type SubjectKind string

const (
	SubjectExe      SubjectKind = "Executable"
	SubjectWildcard SubjectKind = "Wildcard"
	SubjectService  SubjectKind = "Service"
	SubjectUser     SubjectKind = "User"
	SubjectGlobal   SubjectKind = "Global"
)

type PolicyKind string

const (
	PolicyHardBlock         PolicyKind = "HardBlock"
	PolicyOnlyPorts         PolicyKind = "OnlySpecifiedPorts"
	PolicyOutboundOnly      PolicyKind = "OutboundOnly"
	PolicyUnrestrictedPorts PolicyKind = "UnrestrictedTcpUdp"
	PolicyNoRestrictions    PolicyKind = "NoRestrictions"
	PolicyRuleList          PolicyKind = "RuleList"
)

type GranularRule struct {
	ID              string     `json:"id"`
	Name            string     `json:"name,omitempty"`
	Disabled        bool       `json:"disabled,omitempty"`
	Action          RuleAction `json:"action"`
	Direction       Direction  `json:"direction"`
	Protocol        string     `json:"protocol"` // any, tcp, udp, tcpudp
	RemoteAddresses string     `json:"remoteAddresses,omitempty"`
	LocalPorts      string     `json:"localPorts,omitempty"`
	RemotePorts     string     `json:"remotePorts,omitempty"`
	InterfaceName   string     `json:"interfaceName,omitempty"`
	RateLimit       string     `json:"rateLimit,omitempty"`     // e.g. "6/30s", "10/minute", "5/second"
	NativeBackend   string     `json:"nativeBackend,omitempty"` // "", "ufw", "firewalld", "ufw+firewalld"
}

type AppException struct {
	ID              string         `json:"id"`
	SubjectKind     SubjectKind    `json:"subjectKind"`
	Target          string         `json:"target"` // exe path, glob, systemd unit, username, or *
	ExpectedSha256  string         `json:"expectedSha256,omitempty"`
	PolicyKind      PolicyKind     `json:"policyKind"`
	RestrictToLan   bool           `json:"restrictToLan,omitempty"`
	ApplyToChildren bool           `json:"applyToChildren,omitempty"`
	OutTcpPorts     string         `json:"outTcpPorts,omitempty"`
	OutUdpPorts     string         `json:"outUdpPorts,omitempty"`
	InTcpPorts      string         `json:"inTcpPorts,omitempty"`
	InUdpPorts      string         `json:"inUdpPorts,omitempty"`
	Rules           []GranularRule `json:"rules,omitempty"`
	Disabled        bool           `json:"disabled,omitempty"`
	Comment         string         `json:"comment,omitempty"`
	ExpiresAtUtc    *time.Time     `json:"expiresAtUtc,omitempty"`
}

type LanIpRule struct {
	ID             string     `json:"id"`
	Enabled        bool       `json:"enabled"`
	Address        string     `json:"address"`       // IP, CIDR, *, LocalSubnet
	Protocol       string     `json:"protocol"`      // any, tcp, udp
	InboundAction  string     `json:"inboundAction"` // Default, Allow, Block
	InboundPorts   string     `json:"inboundPorts,omitempty"`
	OutboundAction string     `json:"outboundAction"` // Default, Allow, Block
	OutboundPorts  string     `json:"outboundPorts,omitempty"`
	Note           string     `json:"note,omitempty"`
	NativeBackend  string     `json:"nativeBackend,omitempty"` // "", "ufw", "firewalld", "ufw+firewalld"
	ExpiresAtUtc   *time.Time `json:"expiresAtUtc,omitempty"`
}

type DockerContainerRule struct {
	ID             string `json:"id"`
	Enabled        bool   `json:"enabled"`
	ContainerName  string `json:"containerName"`
	NetworkName    string `json:"networkName,omitempty"`
	Address        string `json:"address"`        // Container IP or Docker bridge CIDR (e.g. 172.17.0.2 or 172.18.0.0/16)
	OutboundPolicy string `json:"outboundPolicy"` // AllowAll | BlockInternet | BlockAll
	AllowRemoteIps string `json:"allowRemoteIps,omitempty"`
	BlockRemoteIps string `json:"blockRemoteIps,omitempty"`
	Note           string `json:"note,omitempty"`
}

type ScheduleRule struct {
	ID               string      `json:"id"`
	Enabled          bool        `json:"enabled"`
	Action           RuleAction  `json:"action"` // Allow or Block
	SubjectKind      SubjectKind `json:"subjectKind"`
	Target           string      `json:"target"`
	Direction        Direction   `json:"direction"`
	Protocol         string      `json:"protocol"`
	RemoteAddresses  string      `json:"remoteAddresses,omitempty"`
	Ports            string      `json:"ports,omitempty"`
	Kind             string      `json:"kind"`            // OnceRange | RecurringDays
	OutsideBehavior  string      `json:"outsideBehavior"` // Revert | Opposite
	StartTimeUtc     *time.Time  `json:"startTimeUtc,omitempty"`
	EndTimeUtc       *time.Time  `json:"endTimeUtc,omitempty"`
	StartSeconds     int         `json:"startSeconds,omitempty"`
	EndSeconds       int         `json:"endSeconds,omitempty"`
	DaysMask         int         `json:"daysMask,omitempty"`
	UtcOffsetMinutes *int        `json:"utcOffsetMinutes,omitempty"`
}

type BlocklistConfig struct {
	EnableBlocklists     bool   `json:"enableBlocklists"`
	EnablePortBlocklist  bool   `json:"enablePortBlocklist"`
	EnableHostsBlocklist bool   `json:"enableHostsBlocklist"`
	CustomBlockedIps     string `json:"customBlockedIps,omitempty"`
	CustomBlockedPorts   string `json:"customBlockedPorts,omitempty"`
}

type AutoBanConfig struct {
	Enabled      bool   `json:"enabled"`
	Threshold    int    `json:"threshold"`    // e.g. 15 blocked hits
	WindowSec    int    `json:"windowSec"`    // e.g. 60 seconds
	DurationMins int    `json:"durationMins"` // e.g. 30 minutes
	AllowBanLan  bool   `json:"allowBanLan,omitempty"`
	WhitelistIps string `json:"whitelistIps,omitempty"`
}

type WebhookConfig struct {
	Enabled          bool   `json:"enabled"`
	Url              string `json:"url,omitempty"`
	AlertOnAutoBan   bool   `json:"alertOnAutoBan"`
	AlertOnHashGuard bool   `json:"alertOnHashGuard"`
	AlertOnPortScan  bool   `json:"alertOnPortScan"`
	MinIntervalSec   int    `json:"minIntervalSec"`
}

type ConfigSnapshotInfo struct {
	Name      string    `json:"name"`
	SizeBytes int64     `json:"sizeBytes"`
	ModTime   time.Time `json:"modTime"`
}

type ServerConfig struct {
	Mode                     FirewallMode          `json:"mode"`
	ProtectedSshPort         int                   `json:"protectedSshPort"`
	AllowLocalSubnet         bool                  `json:"allowLocalSubnet"`
	BlockAllLanInbound       bool                  `json:"blockAllLanInbound,omitempty"`
	BlockAllLanOutbound      bool                  `json:"blockAllLanOutbound,omitempty"`
	BlockAllInternetInbound  bool                  `json:"blockAllInternetInbound,omitempty"`
	BlockAllInternetOutbound bool                  `json:"blockAllInternetOutbound,omitempty"`
	InboundInternetPolicy    string                `json:"inboundInternetPolicy,omitempty"`  // BlockWithExceptions | BlockAll | AllowAll
	InboundLanPolicy         string                `json:"inboundLanPolicy,omitempty"`       // BlockWithExceptions | BlockAll | AllowAll
	OutboundInternetPolicy   string                `json:"outboundInternetPolicy,omitempty"` // BlockWithExceptions | BlockAll | AllowAll
	OutboundLanPolicy        string                `json:"outboundLanPolicy,omitempty"`      // BlockWithExceptions | BlockAll | AllowAll
	EnableExeHashGuard       bool                  `json:"enableExeHashGuard"`
	EnablePortScanProtect    bool                  `json:"enablePortScanProtect"`
	EnableRawSocketBlock     bool                  `json:"enableRawSocketBlock"`
	IcmpPingMode             string                `json:"icmpPingMode,omitempty"`          // AllowAll | BlockInternet | BlockAll
	DockerDefaultOutbound    string                `json:"dockerDefaultOutbound,omitempty"` // ""/AllowAll | BlockInternet | BlockAll
	BlockedInterfaces        []string              `json:"blockedInterfaces,omitempty"`
	Blocklists               BlocklistConfig       `json:"blocklists"`
	AutoBan                  AutoBanConfig         `json:"autoBan"`
	Webhook                  WebhookConfig         `json:"webhook"`
	AppExceptions            []AppException        `json:"appExceptions"`
	LanRules                 []LanIpRule           `json:"lanRules"`
	DockerRules              []DockerContainerRule `json:"dockerRules,omitempty"`
	Schedules                []ScheduleRule        `json:"schedules,omitempty"`
	UpdatedAtUtc             time.Time             `json:"updatedAtUtc"`
}

const (
	ZoneBlockAll            = "BlockAll"
	ZoneBlockWithExceptions = "BlockWithExceptions"
	ZoneAllowAll            = "AllowAll"
)

type ZonePolicies struct {
	InboundInternet  string
	InboundLan       string
	OutboundInternet string
	OutboundLan      string
}

func normalizeZonePolicy(v string) string {
	switch strings.TrimSpace(v) {
	case ZoneBlockAll, ZoneBlockWithExceptions, ZoneAllowAll:
		return strings.TrimSpace(v)
	default:
		return ""
	}
}

// EffectiveZonePolicies resolves the 3-state directional zone policies (preserving legacy boolean configs).
func (c ServerConfig) EffectiveZonePolicies() ZonePolicies {
	zp := ZonePolicies{
		InboundInternet:  normalizeZonePolicy(c.InboundInternetPolicy),
		InboundLan:       normalizeZonePolicy(c.InboundLanPolicy),
		OutboundInternet: normalizeZonePolicy(c.OutboundInternetPolicy),
		OutboundLan:      normalizeZonePolicy(c.OutboundLanPolicy),
	}
	if zp.InboundInternet == "" {
		if c.BlockAllInternetInbound {
			zp.InboundInternet = ZoneBlockAll
		} else {
			zp.InboundInternet = ZoneBlockWithExceptions
		}
	}
	if zp.InboundLan == "" {
		if c.BlockAllLanInbound {
			zp.InboundLan = ZoneBlockAll
		} else if c.AllowLocalSubnet {
			zp.InboundLan = ZoneAllowAll
		} else {
			zp.InboundLan = ZoneBlockWithExceptions
		}
	}
	if zp.OutboundInternet == "" {
		if c.BlockAllInternetOutbound {
			zp.OutboundInternet = ZoneBlockAll
		} else if c.Mode == ModeAllowOutgoing {
			zp.OutboundInternet = ZoneAllowAll
		} else {
			zp.OutboundInternet = ZoneBlockWithExceptions
		}
	}
	if zp.OutboundLan == "" {
		if c.BlockAllLanOutbound {
			zp.OutboundLan = ZoneBlockAll
		} else if c.AllowLocalSubnet {
			zp.OutboundLan = ZoneAllowAll
		} else {
			zp.OutboundLan = ZoneBlockWithExceptions
		}
	}
	return zp
}

type PacketContext struct {
	Direction     Direction `json:"direction"`
	Protocol      string    `json:"protocol"` // TCP, UDP, ICMP, RAW
	IsForwarded   bool      `json:"isForwarded,omitempty"`
	LocalIP       string    `json:"localIp"`
	LocalPort     int       `json:"localPort"`
	RemoteIP      string    `json:"remoteIp"`
	RemotePort    int       `json:"remotePort"`
	InterfaceName string    `json:"interfaceName"`
	PID           int       `json:"pid"`
	PPID          int       `json:"ppid"`
	ExePath       string    `json:"exePath"`
	ExeSha256     string    `json:"exeSha256,omitempty"`
	ServiceUnit   string    `json:"serviceUnit,omitempty"`
	UserName      string    `json:"userName,omitempty"`
	UID           int       `json:"uid"`
	CommandLine   string    `json:"commandLine,omitempty"`
}

type VerdictResult struct {
	Allow       bool   `json:"allow"`
	Weight      int    `json:"weight"`
	ReasonLabel string `json:"reasonLabel"`
	MatchedID   string `json:"matchedId,omitempty"`
}

type BlockLogEntry struct {
	ID            string    `json:"id"`
	TimestampUtc  time.Time `json:"timestampUtc"`
	EventType     string    `json:"eventType"` // BLOCK | LEARN_ALLOW | AUDIT
	Direction     Direction `json:"direction"`
	Protocol      string    `json:"protocol"`
	InterfaceName string    `json:"interfaceName"`
	LocalIP       string    `json:"localIp"`
	LocalPort     int       `json:"localPort"`
	RemoteIP      string    `json:"remoteIp"`
	RemotePort    int       `json:"remotePort"`
	Network       string    `json:"network"` // Internet | Local | Loopback
	PID           int       `json:"pid"`
	PPID          int       `json:"ppid"`
	ExePath       string    `json:"exePath"`
	ProcessName   string    `json:"processName"`
	ServiceUnit   string    `json:"serviceUnit,omitempty"`
	UserName      string    `json:"userName,omitempty"`
	CommandLine   string    `json:"commandLine,omitempty"`
	Reason        string    `json:"reason"`
}

type HostStatusSnapshot struct {
	DaemonVersion      string       `json:"daemonVersion"`
	OSPrettyName       string       `json:"osPrettyName"`
	DistroID           string       `json:"distroId"` // ubuntu, debian, ol, etc.
	SELinuxMode        string       `json:"selinuxMode"`
	KernelVersion      string       `json:"kernelVersion"`
	Mode               FirewallMode `json:"mode"`
	NfQueueActive      bool         `json:"nfqueueActive"`
	NativeFirewall     string       `json:"nativeFirewall,omitempty"`
	NativeTakenOver    bool         `json:"nativeTakenOver"`
	UfwInstalled       bool         `json:"ufwInstalled,omitempty"`
	FirewalldInstalled bool         `json:"firewalldInstalled,omitempty"`
	AppExceptionsCount int          `json:"appExceptionsCount"`
	LanRulesCount      int          `json:"lanRulesCount"`
	SchedulesCount     int          `json:"schedulesCount"`
	Config             ServerConfig `json:"config"`
}
