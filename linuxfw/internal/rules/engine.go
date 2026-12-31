package rules

import (
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxfw/internal/model"
)

const (
	WeightSystemSafe  = 7000000
	WeightBlocklist   = 6500000
	WeightInterface   = 6300000
	WeightLanRule     = 6200000
	WeightAppRule     = 5500000
	WeightAppPolicy   = 5000000
	WeightModeDefault = 4000000
	WeightFallback    = 3000000
)

func DefaultConfig(sshPort int) model.ServerConfig {
	if sshPort <= 0 || sshPort > 65535 {
		sshPort = 22
	}
	return model.ServerConfig{
		Mode:                  model.ModeNormal,
		ProtectedSshPort:      sshPort,
		AllowLocalSubnet:      false,
		EnableExeHashGuard:    false,
		EnablePortScanProtect: true,
		EnableRawSocketBlock:  false,
		Blocklists: model.BlocklistConfig{
			EnableBlocklists:     true,
			EnablePortBlocklist:  true,
			EnableHostsBlocklist: true,
			CustomBlockedPorts:   "23,135,137,138,139,445,1900,4444,31337",
		},
		AppExceptions: DefaultLinuxSystemExceptions(),
		LanRules:      []model.LanIpRule{},
		Schedules:     []model.ScheduleRule{},
		UpdatedAtUtc:  time.Now().UTC(),
	}
}

func DefaultLinuxSystemExceptions() []model.AppException {
	return []model.AppException{
		{
			ID:          "sys-sshd",
			SubjectKind: model.SubjectService,
			Target:      "sshd.service",
			PolicyKind:  model.PolicyNoRestrictions,
			Comment:     "Anti-Lockout OpenSSH Service",
		},
		{
			ID:          "sys-ssh-service",
			SubjectKind: model.SubjectService,
			Target:      "ssh.service",
			PolicyKind:  model.PolicyNoRestrictions,
			Comment:     "Anti-Lockout OpenSSH (Debian/Ubuntu)",
		},
	}
}

func ClassifyNetwork(ipStr string) string {
	clean := strings.TrimSpace(ipStr)
	if i := strings.IndexByte(clean, '/'); i > 0 {
		clean = clean[:i]
	}
	ip := net.ParseIP(clean)
	if ip == nil || ip.IsUnspecified() {
		return "None"
	}
	if ip.IsLoopback() {
		return "Loopback"
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 10 ||
			(v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) ||
			(v4[0] == 192 && v4[1] == 168) ||
			(v4[0] == 169 && v4[1] == 254) ||
			(v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) ||
			(v4[0]&0xF0) == 0xE0 {
			return "Local"
		}
		return "Internet"
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || (len(ip) == 16 && (ip[0]&0xFE) == 0xFC) {
		return "Local"
	}
	return "Internet"
}

func Evaluate(cfg model.ServerConfig, ctx model.PacketContext, nowUtc time.Time) model.VerdictResult {
	switch cfg.Mode {
	case model.ModeDisabled:
		return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Mode: Disabled (Allow All)"}
	case model.ModeBlockAll:
		if ctx.Direction == model.DirIn && cfg.ProtectedSshPort > 0 && ctx.LocalPort == cfg.ProtectedSshPort && strings.EqualFold(ctx.Protocol, "TCP") {
			return model.VerdictResult{Allow: true, Weight: WeightSystemSafe, ReasonLabel: "Anti-Lockout SSH"}
		}
		return model.VerdictResult{Allow: false, Weight: WeightFallback, ReasonLabel: "Mode: BlockAll"}
	}

	// Anti-lockout SSH
	if cfg.ProtectedSshPort > 0 && strings.EqualFold(ctx.Protocol, "TCP") {
		if (ctx.Direction == model.DirIn && ctx.LocalPort == cfg.ProtectedSshPort) ||
			(ctx.Direction == model.DirOut && ctx.LocalPort == cfg.ProtectedSshPort) {
			return model.VerdictResult{Allow: true, Weight: WeightSystemSafe, ReasonLabel: fmt.Sprintf("Anti-Lockout SSH (%d/tcp)", cfg.ProtectedSshPort)}
		}
	}

	// Blocked interface check
	for _, bif := range cfg.BlockedInterfaces {
		if bif != "" && strings.EqualFold(bif, ctx.InterfaceName) {
			return model.VerdictResult{Allow: false, Weight: WeightInterface, ReasonLabel: "Blocked Interface: " + bif}
		}
	}

	if cfg.EnableRawSocketBlock && !strings.EqualFold(ctx.Protocol, "TCP") && !strings.EqualFold(ctx.Protocol, "UDP") &&
		!strings.EqualFold(ctx.Protocol, "ICMP") && !strings.EqualFold(ctx.Protocol, "ICMPv6") {
		return model.VerdictResult{Allow: false, Weight: WeightInterface, ReasonLabel: "Raw Socket Block (" + ctx.Protocol + ")"}
	}

	if ctx.Direction == model.DirIn && (strings.EqualFold(ctx.Protocol, "ICMP") || strings.EqualFold(ctx.Protocol, "ICMPv6")) {
		if cfg.IcmpPingMode == "BlockAll" && ClassifyNetwork(ctx.RemoteIP) != "Loopback" {
			return model.VerdictResult{Allow: false, Weight: WeightInterface, ReasonLabel: "ICMP Ping Blocked (BlockAll)"}
		}
		if cfg.IcmpPingMode == "BlockInternet" && ClassifyNetwork(ctx.RemoteIP) == "Internet" {
			return model.VerdictResult{Allow: false, Weight: WeightInterface, ReasonLabel: "ICMP Ping Blocked (Internet)"}
		}
	}

	// Docker container / bridge network rules
	for _, dr := range cfg.DockerRules {
		if !dr.Enabled || strings.TrimSpace(dr.Address) == "" {
			continue
		}
		localMatches := MatchesAddressList(ctx.LocalIP, dr.Address)
		remoteMatches := MatchesAddressList(ctx.RemoteIP, dr.Address)
		if !localMatches && !remoteMatches {
			continue
		}
		peerIP := ctx.RemoteIP
		if !localMatches && remoteMatches {
			peerIP = ctx.LocalIP
		}
		if strings.TrimSpace(dr.BlockRemoteIps) != "" && MatchesAddressList(peerIP, dr.BlockRemoteIps) {
			return model.VerdictResult{Allow: false, Weight: WeightLanRule + 55, ReasonLabel: "Docker Block IP: " + dr.ContainerName, MatchedID: dr.ID}
		}
		if strings.TrimSpace(dr.AllowRemoteIps) != "" && MatchesAddressList(peerIP, dr.AllowRemoteIps) {
			return model.VerdictResult{Allow: true, Weight: WeightLanRule + 55, ReasonLabel: "Docker Allow IP: " + dr.ContainerName, MatchedID: dr.ID}
		}
		switch dr.OutboundPolicy {
		case "BlockAll":
			return model.VerdictResult{Allow: false, Weight: WeightLanRule + 50, ReasonLabel: "Docker BlockAll: " + dr.ContainerName, MatchedID: dr.ID}
		case "BlockInternet":
			if ctx.Direction == model.DirOut && localMatches {
				if ClassifyNetwork(ctx.RemoteIP) == "Internet" {
					return model.VerdictResult{Allow: false, Weight: WeightLanRule + 50, ReasonLabel: "Docker Block Internet: " + dr.ContainerName, MatchedID: dr.ID}
				}
				return model.VerdictResult{Allow: true, Weight: WeightLanRule + 50, ReasonLabel: "Docker LAN Permit: " + dr.ContainerName, MatchedID: dr.ID}
			}
		case "AllowAll":
			if ctx.Direction == model.DirOut && localMatches {
				return model.VerdictResult{Allow: true, Weight: WeightLanRule + 50, ReasonLabel: "Docker Allow Outbound: " + dr.ContainerName, MatchedID: dr.ID}
			}
		}
	}

	// Directional Master Network Blocks (keep ProtectedSshPort & Loopback safe above)
	zp := cfg.EffectiveZonePolicies()
	netClass := ClassifyNetwork(ctx.RemoteIP)
	if ctx.Direction == model.DirIn {
		if zp.InboundLan == model.ZoneBlockAll && netClass == "Local" {
			return model.VerdictResult{Allow: false, Weight: WeightBlocklist + 100, ReasonLabel: "Block All LAN (Inbound, No Exceptions)"}
		}
		if zp.InboundInternet == model.ZoneBlockAll && netClass == "Internet" {
			return model.VerdictResult{Allow: false, Weight: WeightBlocklist + 100, ReasonLabel: "Block All Internet (Inbound, No Exceptions)"}
		}
	} else if ctx.Direction == model.DirOut {
		if zp.OutboundLan == model.ZoneBlockAll && netClass == "Local" {
			return model.VerdictResult{Allow: false, Weight: WeightBlocklist + 100, ReasonLabel: "Block All LAN (Outbound, No Exceptions)"}
		}
		if zp.OutboundInternet == model.ZoneBlockAll && netClass == "Internet" {
			return model.VerdictResult{Allow: false, Weight: WeightBlocklist + 100, ReasonLabel: "Block All Internet (Outbound, No Exceptions)"}
		}
	}

	// Blocklist IP / Port check
	if cfg.Blocklists.EnableBlocklists {
		if cfg.Blocklists.CustomBlockedIps != "" && MatchesAddressList(ctx.RemoteIP, cfg.Blocklists.CustomBlockedIps) {
			return model.VerdictResult{Allow: false, Weight: WeightBlocklist, ReasonLabel: "Blocklist IP"}
		}
		targetPort := ctx.RemotePort
		if ctx.Direction == model.DirIn {
			targetPort = ctx.LocalPort
		}
		if cfg.Blocklists.EnablePortBlocklist && cfg.Blocklists.CustomBlockedPorts != "" && MatchesPortList(targetPort, cfg.Blocklists.CustomBlockedPorts) {
			return model.VerdictResult{Allow: false, Weight: WeightBlocklist, ReasonLabel: fmt.Sprintf("Blocklist Port (%d)", targetPort)}
		}
	}

	// LAN / IP Rules
	for _, lr := range cfg.LanRules {
		if !lr.Enabled {
			continue
		}
		if lr.ExpiresAtUtc != nil && nowUtc.After(*lr.ExpiresAtUtc) {
			continue
		}
		if !protoMatch(lr.Protocol, ctx.Protocol) {
			continue
		}
		if !MatchesAddressList(ctx.RemoteIP, lr.Address) {
			continue
		}
		act := lr.OutboundAction
		ports := lr.OutboundPorts
		targetPort := ctx.RemotePort
		if ctx.Direction == model.DirIn {
			act = lr.InboundAction
			ports = lr.InboundPorts
			targetPort = ctx.LocalPort
		}
		if strings.EqualFold(act, "Default") || act == "" {
			continue
		}
		if ports != "" && !MatchesPortList(targetPort, ports) {
			continue
		}
		allow := strings.EqualFold(act, "Allow")
		return model.VerdictResult{
			Allow:       allow,
			Weight:      WeightLanRule,
			ReasonLabel: fmt.Sprintf("LAN/IP Rule (%s %s)", act, lr.Address),
			MatchedID:   lr.ID,
		}
	}

	// App Exceptions
	type cand struct {
		allow  bool
		weight int
		label  string
		id     string
	}
	var best *cand
	consider := func(allow bool, weight int, label, id string) {
		if best == nil || weight > best.weight || (weight == best.weight && !allow) {
			best = &cand{allow: allow, weight: weight, label: label, id: id}
		}
	}

	for _, sr := range cfg.Schedules {
		if !sr.Enabled {
			continue
		}
		active := IsScheduleActiveAt(sr, nowUtc.Local())
		var effAction model.RuleAction
		if active {
			effAction = sr.Action
		} else if strings.EqualFold(sr.OutsideBehavior, "Opposite") {
			if sr.Action == model.ActionBlock {
				effAction = model.ActionAllow
			} else {
				effAction = model.ActionBlock
			}
		} else {
			continue
		}

		if sr.Direction != model.DirInOut && sr.Direction != ctx.Direction {
			continue
		}
		if !protoMatch(sr.Protocol, ctx.Protocol) {
			continue
		}
		if sr.SubjectKind != "" && sr.SubjectKind != model.SubjectGlobal {
			tmpEx := model.AppException{SubjectKind: sr.SubjectKind, Target: sr.Target}
			if !subjectMatches(tmpEx, ctx) {
				continue
			}
		}
		if sr.RemoteAddresses != "" && !MatchesAddressList(ctx.RemoteIP, sr.RemoteAddresses) {
			continue
		}
		p := ctx.RemotePort
		if ctx.Direction == model.DirIn {
			p = ctx.LocalPort
		}
		if sr.Ports != "" && !MatchesPortList(p, sr.Ports) {
			continue
		}
		consider(effAction == model.ActionAllow, WeightAppRule+50, fmt.Sprintf("Scheduled (%s): %s", effAction, sr.Target), sr.ID)
	}

	for _, ex := range cfg.AppExceptions {
		if ex.Disabled {
			continue
		}
		if ex.ExpiresAtUtc != nil && nowUtc.After(*ex.ExpiresAtUtc) {
			continue
		}
		if !subjectMatches(ex, ctx) {
			continue
		}
		if cfg.EnableExeHashGuard && ex.ExpectedSha256 != "" && ctx.ExeSha256 != "" &&
			!strings.EqualFold(ex.ExpectedSha256, ctx.ExeSha256) {
			consider(false, WeightAppRule+1000, "Executable Hash Guard Mismatch", ex.ID)
			continue
		}

		if ex.PolicyKind == model.PolicyHardBlock {
			consider(false, WeightAppPolicy, "App Hard Block: "+ex.Target, ex.ID)
			continue
		}

		if ex.RestrictToLan && ClassifyNetwork(ctx.RemoteIP) == "Internet" {
			consider(false, WeightAppPolicy, "Restricted to Local Network: "+ex.Target, ex.ID)
			continue
		}

		switch ex.PolicyKind {
		case model.PolicyNoRestrictions, model.PolicyUnrestrictedPorts:
			if strings.EqualFold(ctx.Protocol, "TCP") || strings.EqualFold(ctx.Protocol, "UDP") || ex.PolicyKind == model.PolicyNoRestrictions {
				consider(true, WeightAppPolicy, "App Whitelist: "+ex.Target, ex.ID)
			}
		case model.PolicyOutboundOnly:
			if ctx.Direction == model.DirOut && (strings.EqualFold(ctx.Protocol, "TCP") || strings.EqualFold(ctx.Protocol, "UDP")) {
				consider(true, WeightAppPolicy, "App Outbound Allowed: "+ex.Target, ex.ID)
			}
		case model.PolicyOnlyPorts:
			if matchesAppPorts(ex, ctx) {
				consider(true, WeightAppPolicy, "App Port Whitelist: "+ex.Target, ex.ID)
			}
		case model.PolicyRuleList:
			for _, gr := range ex.Rules {
				if gr.Disabled {
					continue
				}
				if granularMatches(gr, ctx) {
					w := WeightAppRule
					if gr.Action == model.ActionBlock {
						w += 100
					}
					consider(gr.Action == model.ActionAllow, w, fmt.Sprintf("App Rule (%s): %s", gr.Action, ex.Target), ex.ID)
				}
			}
		}
	}

	if best != nil {
		return model.VerdictResult{
			Allow:       best.allow,
			Weight:      best.weight,
			ReasonLabel: best.label,
			MatchedID:   best.id,
		}
	}

	// LAN Only or AllowLocalSubnet permit
	if cfg.Mode == model.ModeLanOnly {
		netKind := ClassifyNetwork(ctx.RemoteIP)
		if netKind == "Local" || netKind == "Loopback" {
			return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Mode: LAN Only (Local Permit)"}
		}
		return model.VerdictResult{Allow: false, Weight: WeightFallback, ReasonLabel: "Mode: LAN Only (Block Internet)"}
	}

	if netClass == "Loopback" {
		return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Allow Loopback"}
	}
	if ctx.Direction == model.DirIn {
		if netClass == "Local" && zp.InboundLan == model.ZoneAllowAll {
			return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Allow LAN (Inbound)"}
		}
		if netClass == "Internet" && zp.InboundInternet == model.ZoneAllowAll {
			return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Allow Internet (Inbound)"}
		}
	} else if ctx.Direction == model.DirOut {
		if netClass == "Local" && zp.OutboundLan == model.ZoneAllowAll {
			return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Allow LAN (Outbound)"}
		}
		if netClass == "Internet" && zp.OutboundInternet == model.ZoneAllowAll {
			return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Allow Internet (Outbound)"}
		}
	}

	if ctx.IsForwarded && ctx.Direction == model.DirOut && cfg.Mode != model.ModeBlockAll && cfg.Mode != model.ModeLanOnly {
		switch cfg.DockerDefaultOutbound {
		case "BlockAll":
			return model.VerdictResult{Allow: false, Weight: WeightModeDefault, ReasonLabel: "Docker Default Policy: BlockAll"}
		case "BlockInternet":
			if ClassifyNetwork(ctx.RemoteIP) == "Internet" {
				return model.VerdictResult{Allow: false, Weight: WeightModeDefault, ReasonLabel: "Docker Default Policy: Block Internet"}
			}
			return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Docker Default Policy: LAN Permit"}
		default:
			return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Docker / Forward Outbound"}
		}
	}

	if cfg.Mode == model.ModeLearning {
		return model.VerdictResult{Allow: true, Weight: WeightModeDefault, ReasonLabel: "Mode: Learning (Auto-Allowed)"}
	}

	return model.VerdictResult{Allow: false, Weight: WeightFallback, ReasonLabel: "Default Fallback Block"}
}

func subjectMatches(ex model.AppException, ctx model.PacketContext) bool {
	switch ex.SubjectKind {
	case model.SubjectGlobal:
		return true
	case model.SubjectExe:
		return ctx.ExePath != "" && strings.EqualFold(path.Clean(ex.Target), path.Clean(ctx.ExePath))
	case model.SubjectWildcard:
		if ctx.ExePath == "" {
			return false
		}
		ok, _ := path.Match(strings.ToLower(ex.Target), strings.ToLower(ctx.ExePath))
		if ok {
			return true
		}
		prefix := strings.TrimSuffix(strings.ToLower(ex.Target), "*")
		return strings.HasPrefix(strings.ToLower(ctx.ExePath), prefix)
	case model.SubjectService:
		return ctx.ServiceUnit != "" && strings.EqualFold(strings.TrimSuffix(ex.Target, ".service"), strings.TrimSuffix(ctx.ServiceUnit, ".service"))
	case model.SubjectUser:
		return ctx.UserName != "" && strings.EqualFold(ex.Target, ctx.UserName)
	default:
		return false
	}
}

func matchesAppPorts(ex model.AppException, ctx model.PacketContext) bool {
	p := ctx.RemotePort
	if ctx.Direction == model.DirIn {
		p = ctx.LocalPort
	}
	isTcp := strings.EqualFold(ctx.Protocol, "TCP")
	isUdp := strings.EqualFold(ctx.Protocol, "UDP")
	if ctx.Direction == model.DirOut {
		if isTcp && ex.OutTcpPorts != "" && MatchesPortList(p, ex.OutTcpPorts) {
			return true
		}
		if isUdp && ex.OutUdpPorts != "" && MatchesPortList(p, ex.OutUdpPorts) {
			return true
		}
	} else {
		if isTcp && ex.InTcpPorts != "" && MatchesPortList(p, ex.InTcpPorts) {
			return true
		}
		if isUdp && ex.InUdpPorts != "" && MatchesPortList(p, ex.InUdpPorts) {
			return true
		}
	}
	return false
}

func granularMatches(gr model.GranularRule, ctx model.PacketContext) bool {
	if gr.Direction != model.DirInOut && gr.Direction != ctx.Direction {
		return false
	}
	if !protoMatch(gr.Protocol, ctx.Protocol) {
		return false
	}
	if gr.InterfaceName != "" && !strings.EqualFold(gr.InterfaceName, ctx.InterfaceName) {
		return false
	}
	if gr.RemoteAddresses != "" && !MatchesAddressList(ctx.RemoteIP, gr.RemoteAddresses) {
		return false
	}
	if gr.LocalPorts != "" && !MatchesPortList(ctx.LocalPort, gr.LocalPorts) {
		return false
	}
	if gr.RemotePorts != "" && !MatchesPortList(ctx.RemotePort, gr.RemotePorts) {
		return false
	}
	return true
}

func protoMatch(ruleProto, pktProto string) bool {
	rp := strings.TrimSpace(strings.ToLower(ruleProto))
	if rp == "" || rp == "any" || rp == "*" {
		return true
	}
	pp := strings.TrimSpace(strings.ToLower(pktProto))
	if rp == "tcpudp" {
		return pp == "tcp" || pp == "udp"
	}
	return rp == pp
}

func MatchesAddressList(ipStr, patternList string) bool {
	if strings.TrimSpace(patternList) == "" {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	for _, tok := range strings.Split(patternList, ",") {
		p := strings.TrimSpace(tok)
		if p == "" {
			continue
		}
		if p == "*" || strings.EqualFold(p, "any") || strings.EqualFold(p, "Anywhere") {
			return true
		}
		if strings.EqualFold(p, "LocalSubnet") || strings.EqualFold(p, "LAN") {
			nk := ClassifyNetwork(ipStr)
			if nk == "Local" || nk == "Loopback" {
				return true
			}
			continue
		}
		if ip == nil {
			continue
		}
		if strings.Contains(p, "/") {
			_, cidr, err := net.ParseCIDR(p)
			if err == nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if target := net.ParseIP(p); target != nil && target.Equal(ip) {
			return true
		}
	}
	return false
}

func MatchesPortList(port int, spec string) bool {
	s := strings.TrimSpace(spec)
	if s == "" {
		return false
	}
	if s == "*" {
		return true
	}
	if port <= 0 {
		return false
	}
	for _, tok := range strings.Split(s, ",") {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if t == "*" {
			return true
		}
		if i := strings.IndexByte(t, '/'); i > 0 {
			t = t[:i]
		}
		sep := "-"
		if strings.Contains(t, ":") {
			sep = ":"
		}
		if strings.Contains(t, sep) {
			parts := strings.SplitN(t, sep, 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && port >= lo && port <= hi {
				return true
			}
			continue
		}
		if p, err := strconv.Atoi(t); err == nil && p == port {
			return true
		}
	}
	return false
}

// ShouldAutoBanIp ensures loopback, protected LAN/private subnets (unless explicitly allowed),
// and admin-whitelisted IPs/CIDRs are never auto-banned.
func ShouldAutoBanIp(cfg model.ServerConfig, ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	if !cfg.AutoBan.AllowBanLan && ClassifyNetwork(ipStr) != "Internet" {
		return false
	}
	if strings.TrimSpace(cfg.AutoBan.WhitelistIps) != "" && MatchesAddressList(ipStr, cfg.AutoBan.WhitelistIps) {
		return false
	}
	return true
}

// RateLimiter enforces GranularRule.RateLimit (e.g. "6/30s", "10/minute") in userspace
// for both Global outbound/host rules and per-App granular allow rules.
type RateLimiter struct {
	mu      sync.Mutex
	windows map[string][]time.Time
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{windows: make(map[string][]time.Time)}
}

func ParseRateLimitSpec(spec string) (limit int, window time.Duration, ok bool) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if s == "" {
		return 0, 0, false
	}
	if s == "limit" || s == "ufw" {
		return 6, 30 * time.Second, true
	}
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return n, time.Minute, true
		}
		return 0, 0, false
	}
	cnt, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || cnt <= 0 {
		return 0, 0, false
	}
	u := strings.TrimSpace(parts[1])
	switch {
	case u == "s" || u == "sec" || u == "second" || u == "seconds" || u == "1s":
		return cnt, time.Second, true
	case u == "m" || u == "min" || u == "minute" || u == "minutes" || u == "60s":
		return cnt, time.Minute, true
	case u == "h" || u == "hr" || u == "hour" || u == "hours":
		return cnt, time.Hour, true
	case strings.HasSuffix(u, "s"):
		if secs, err := strconv.Atoi(strings.TrimSuffix(u, "s")); err == nil && secs > 0 {
			return cnt, time.Duration(secs) * time.Second, true
		}
	case strings.HasSuffix(u, "m"):
		if mins, err := strconv.Atoi(strings.TrimSuffix(u, "m")); err == nil && mins > 0 {
			return cnt, time.Duration(mins) * time.Minute, true
		}
	}
	return 0, 0, false
}

func (rl *RateLimiter) Enforce(cfg model.ServerConfig, ctx model.PacketContext, res model.VerdictResult, nowUtc time.Time) model.VerdictResult {
	if !res.Allow || res.MatchedID == "" {
		return res
	}
	var matchedGr *model.GranularRule
	for _, ex := range cfg.AppExceptions {
		if ex.Disabled || ex.ID != res.MatchedID || ex.PolicyKind != model.PolicyRuleList {
			continue
		}
		for i := range ex.Rules {
			gr := &ex.Rules[i]
			if !gr.Disabled && gr.Action == model.ActionAllow && strings.TrimSpace(gr.RateLimit) != "" && granularMatches(*gr, ctx) {
				matchedGr = gr
				break
			}
		}
		if matchedGr != nil {
			break
		}
	}
	if matchedGr == nil {
		return res
	}
	limit, win, ok := ParseRateLimitSpec(matchedGr.RateLimit)
	if !ok {
		return res
	}
	key := matchedGr.ID + "|" + ctx.RemoteIP
	rl.mu.Lock()
	defer rl.mu.Unlock()
	cutoff := nowUtc.Add(-win)
	var kept []time.Time
	for _, ts := range rl.windows[key] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		rl.windows[key] = kept
		return model.VerdictResult{
			Allow:       false,
			Weight:      res.Weight + 1,
			ReasonLabel: fmt.Sprintf("Rate Limit Exceeded (%s)", matchedGr.RateLimit),
			MatchedID:   res.MatchedID,
		}
	}
	kept = append(kept, nowUtc)
	rl.windows[key] = kept
	if len(rl.windows) > 4096 {
		for k, v := range rl.windows {
			if len(v) == 0 || v[len(v)-1].Before(cutoff) {
				delete(rl.windows, k)
			}
		}
	}
	return res
}
