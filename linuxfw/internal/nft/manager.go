package nft

import (
	"bytes"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"linuxfw/internal/model"
)

const TableName = "linuxfw"

func BuildRuleset(cfg model.ServerConfig, queueNum uint16) string {
	if cfg.Mode == model.ModeDisabled {
		return ""
	}

	sshPort := cfg.ProtectedSshPort
	if sshPort <= 0 || sshPort > 65535 {
		sshPort = 22
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("table inet %s {\n", TableName))

	rateRules := collectRateLimitRules(cfg)
	for i := range rateRules {
		b.WriteString(fmt.Sprintf("  set lfw_rl4_%d { type ipv4_addr; size 16384; flags dynamic,timeout; timeout 2m; }\n", i))
		b.WriteString(fmt.Sprintf("  set lfw_rl6_%d { type ipv6_addr; size 16384; flags dynamic,timeout; timeout 2m; }\n", i))
	}

	zp := cfg.EffectiveZonePolicies()

	// Helper chain evaluated in prerouting BEFORE Docker dstnat (-100)
	// so Global Block rules & Blocklist ports drop Docker host-mapped ports (e.g. -p 3500:80)
	// immediately, while narrow/global Allow rules mark ct mark 0x100 for remapped forward accepts.
	b.WriteString("  chain pre_filter {\n")
	if cfg.Mode != model.ModeBlockAll && cfg.Mode != model.ModeDisabled {
		if zp.InboundLan == model.ZoneBlockAll {
			b.WriteString("    ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } ct state new drop comment \"Block All LAN Inbound\"\n")
			b.WriteString("    ip6 saddr { fe80::/10, fc00::/7 } ct state new drop comment \"Block All LAN6 Inbound\"\n")
		}
		if zp.InboundInternet == model.ZoneBlockAll {
			b.WriteString("    ip saddr != { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } ct state new drop comment \"Block All Internet Inbound\"\n")
			b.WriteString("    ip6 saddr != { ::1/128, fe80::/10, fc00::/7 } ct state new drop comment \"Block All Internet6 Inbound\"\n")
		}
		if cfg.Blocklists.EnableBlocklists {
			if cfg.Blocklists.CustomBlockedIps != "" {
				emitIpDrops(&b, cfg.Blocklists.CustomBlockedIps, "saddr", "Blocklist IP")
			}
			if cfg.Blocklists.EnablePortBlocklist {
				emitPortDrops(&b, cfg.Blocklists.CustomBlockedPorts, "Blocklist Port")
			}
		}
		emitLanPreDrops(&b, cfg, time.Now().UTC())
		emitRateLimitPreRules(&b, rateRules)
		emitGlobalPreRules(&b, cfg)
	}
	b.WriteString("  }\n")

	// Prerouting hook (priority -150 runs BEFORE Docker dstnat priority -100)
	b.WriteString("  chain prerouting {\n")
	b.WriteString("    type filter hook prerouting priority -150; policy accept;\n")
	b.WriteString("    iif \"lo\" accept\n")
	b.WriteString(fmt.Sprintf("    tcp dport %d accept comment \"Anti-Lockout SSH\"\n", sshPort))
	for _, ifName := range cfg.BlockedInterfaces {
		clean := sanitizeName(ifName)
		if clean != "" {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" drop comment \"Blocked Interface\"\n", clean))
		}
	}
	if cfg.Mode == model.ModeBlockAll {
		b.WriteString("    drop comment \"BlockAll Mode\"\n")
	} else {
		b.WriteString("    jump pre_filter\n")
	}
	b.WriteString("  }\n")

	// Input chain
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority -10; policy accept;\n")
	b.WriteString("    iif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString(fmt.Sprintf("    tcp dport %d accept comment \"Anti-Lockout SSH\"\n", sshPort))

	if cfg.EnablePortScanProtect {
		b.WriteString("    ct state invalid drop comment \"Port Scan / Invalid\"\n")
		b.WriteString("    tcp flags & (fin|syn|rst|psh|ack|urg) == 0 drop comment \"NULL Scan\"\n")
		b.WriteString("    tcp flags & (fin|syn) == (fin|syn) drop comment \"SYN-FIN Scan\"\n")
	}

	for _, ifName := range cfg.BlockedInterfaces {
		clean := sanitizeName(ifName)
		if clean != "" {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" drop comment \"Blocked Interface\"\n", clean))
		}
	}

	if cfg.Mode == model.ModeBlockAll {
		b.WriteString("    drop comment \"BlockAll Mode\"\n")
	} else {
		emitIcmpPingRules(&b, cfg.IcmpPingMode)
		if cfg.EnableRawSocketBlock {
			b.WriteString("    meta l4proto != { tcp, udp, icmp, ipv6-icmp } drop comment \"Raw Socket Block\"\n")
		}
		if cfg.Blocklists.EnableBlocklists && cfg.Blocklists.EnablePortBlocklist {
			emitPortDrops(&b, cfg.Blocklists.CustomBlockedPorts, "Blocklist Port")
		}
		b.WriteString(fmt.Sprintf("    meta l4proto { tcp, udp } ct state new queue num %d bypass\n", queueNum))
	}
	b.WriteString("  }\n")

	// Forward chain (priority -10 runs BEFORE Docker filter FORWARD priority 0)
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority -10; policy accept;\n")
	b.WriteString("    iif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	if cfg.Mode != model.ModeBlockAll {
		emitDockerForwardRules(&b, cfg.DockerRules)
	}
	b.WriteString("    ct status dnat ct mark 0x100 accept comment \"Docker Host-Port Allow\"\n")
	if cfg.Mode != model.ModeBlockAll && cfg.Mode != model.ModeLanOnly {
		emitDockerDefaultForwardRules(&b, cfg.DockerDefaultOutbound)
	}

	if cfg.EnablePortScanProtect {
		b.WriteString("    ct state invalid drop comment \"Port Scan / Invalid\"\n")
	}

	for _, ifName := range cfg.BlockedInterfaces {
		clean := sanitizeName(ifName)
		if clean != "" {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" drop comment \"Blocked Interface\"\n", clean))
			b.WriteString(fmt.Sprintf("    oifname \"%s\" drop comment \"Blocked Interface\"\n", clean))
		}
	}

	if cfg.Mode == model.ModeBlockAll {
		b.WriteString("    drop comment \"BlockAll Mode\"\n")
	} else {
		if cfg.EnableRawSocketBlock {
			b.WriteString("    meta l4proto != { tcp, udp, icmp, ipv6-icmp } drop comment \"Raw Socket Block\"\n")
		}
		if cfg.Blocklists.EnableBlocklists && cfg.Blocklists.EnablePortBlocklist {
			emitPortDrops(&b, cfg.Blocklists.CustomBlockedPorts, "Blocklist Port")
		}
		b.WriteString(fmt.Sprintf("    meta l4proto { tcp, udp } ct state new queue num %d bypass\n", queueNum))
	}
	b.WriteString("  }\n")

	// Output chain
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority -10; policy accept;\n")
	b.WriteString("    oif \"lo\" accept\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString(fmt.Sprintf("    tcp sport %d accept comment \"Anti-Lockout SSH Reply\"\n", sshPort))

	for _, ifName := range cfg.BlockedInterfaces {
		clean := sanitizeName(ifName)
		if clean != "" {
			b.WriteString(fmt.Sprintf("    oifname \"%s\" drop comment \"Blocked Interface\"\n", clean))
		}
	}

	if cfg.Mode == model.ModeBlockAll {
		b.WriteString("    drop comment \"BlockAll Mode\"\n")
	} else {
		if zp.OutboundLan == model.ZoneBlockAll {
			b.WriteString("    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } ct state new drop comment \"Block All LAN Outbound\"\n")
			b.WriteString("    ip6 daddr { fe80::/10, fc00::/7 } ct state new drop comment \"Block All LAN6 Outbound\"\n")
		}
		if zp.OutboundInternet == model.ZoneBlockAll {
			b.WriteString("    ip daddr != { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 } ct state new drop comment \"Block All Internet Outbound\"\n")
			b.WriteString("    ip6 daddr != { ::1/128, fe80::/10, fc00::/7 } ct state new drop comment \"Block All Internet6 Outbound\"\n")
		}
		if cfg.EnableRawSocketBlock {
			b.WriteString("    meta l4proto != { tcp, udp, icmp, ipv6-icmp } drop comment \"Raw Socket Block\"\n")
		}
		if cfg.Blocklists.EnableBlocklists && cfg.Blocklists.EnablePortBlocklist {
			emitPortDrops(&b, cfg.Blocklists.CustomBlockedPorts, "Blocklist Port")
		}
		b.WriteString(fmt.Sprintf("    meta l4proto { tcp, udp } ct state new queue num %d bypass\n", queueNum))
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

func Apply(cfg model.ServerConfig, queueNum uint16) error {
	_ = Remove()
	if cfg.Mode == model.ModeDisabled {
		return nil
	}

	script := BuildRuleset(cfg, queueNum)
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft apply failed: %v (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func Remove() error {
	cmd := exec.Command("nft", "delete", "table", "inet", TableName)
	_ = cmd.Run()
	return nil
}

func collectRateLimitRules(cfg model.ServerConfig) []model.GranularRule {
	var out []model.GranularRule
	for _, ex := range cfg.AppExceptions {
		if ex.Disabled || ex.SubjectKind != model.SubjectGlobal || ex.PolicyKind != model.PolicyRuleList {
			continue
		}
		for _, gr := range ex.Rules {
			if gr.Disabled || gr.Action != model.ActionAllow || strings.TrimSpace(gr.RateLimit) == "" {
				continue
			}
			if _, _, ok := NormalizeNftRate(gr.RateLimit); ok && len(parseValidPorts(gr.LocalPorts)) > 0 {
				out = append(out, gr)
			}
		}
	}
	return out
}

func NormalizeNftRate(spec string) (rate string, burst int, ok bool) {
	s := strings.ToLower(strings.TrimSpace(spec))
	if s == "" {
		return "", 0, false
	}
	if s == "limit" || s == "ufw" {
		return "12/minute", 6, true
	}
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			b := n
			if b > 20 {
				b = 20
			}
			return fmt.Sprintf("%d/minute", n), b, true
		}
		return "", 0, false
	}
	cnt, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || cnt <= 0 {
		return "", 0, false
	}
	unit := strings.TrimSpace(parts[1])
	switch {
	case unit == "s" || unit == "sec" || unit == "second" || unit == "seconds" || unit == "1s":
		b := cnt
		if b > 20 {
			b = 20
		}
		return fmt.Sprintf("%d/second", cnt), b, true
	case unit == "m" || unit == "min" || unit == "minute" || unit == "minutes" || unit == "60s":
		b := cnt
		if b > 20 {
			b = 20
		}
		return fmt.Sprintf("%d/minute", cnt), b, true
	case unit == "h" || unit == "hr" || unit == "hour" || unit == "hours":
		return fmt.Sprintf("%d/hour", cnt), 10, true
	case strings.HasSuffix(unit, "s"):
		if secs, err := strconv.Atoi(strings.TrimSuffix(unit, "s")); err == nil && secs > 0 {
			perMin := (cnt*60 + secs - 1) / secs
			if perMin < 1 {
				perMin = 1
			}
			b := cnt
			if b < 3 {
				b = 3
			}
			if b > 20 {
				b = 20
			}
			return fmt.Sprintf("%d/minute", perMin), b, true
		}
	}
	return "", 0, false
}

func emitRateLimitPreRules(b *strings.Builder, rules []model.GranularRule) {
	for i, gr := range rules {
		rate, burst, ok := NormalizeNftRate(gr.RateLimit)
		if !ok {
			continue
		}
		ports := parseValidPorts(gr.LocalPorts)
		if len(ports) == 0 {
			continue
		}
		portSet := strings.Join(ports, ", ")
		ifPrefix := ""
		if clean := sanitizeName(gr.InterfaceName); clean != "" {
			ifPrefix = fmt.Sprintf("iifname \"%s\" ", clean)
		}
		protos := []string{"tcp"}
		switch strings.ToLower(strings.TrimSpace(gr.Protocol)) {
		case "udp":
			protos = []string{"udp"}
		case "tcpudp", "any", "*", "":
			protos = []string{"tcp", "udp"}
		}
		for _, pr := range protos {
			b.WriteString(fmt.Sprintf("    %s%s dport { %s } ct state new add @lfw_rl4_%d { ip saddr limit rate over %s burst %d packets } drop comment \"Rate Limit\"\n",
				ifPrefix, pr, portSet, i, rate, burst))
			b.WriteString(fmt.Sprintf("    %s%s dport { %s } ct state new add @lfw_rl6_%d { ip6 saddr limit rate over %s burst %d packets } drop comment \"Rate Limit\"\n",
				ifPrefix, pr, portSet, i, rate, burst))
		}
	}
}

func emitLanPreDrops(b *strings.Builder, cfg model.ServerConfig, nowUtc time.Time) {
	var addrs []string
	for _, lr := range cfg.LanRules {
		if !lr.Enabled || !strings.EqualFold(lr.InboundAction, "Block") {
			continue
		}
		if lr.ExpiresAtUtc != nil && nowUtc.After(*lr.ExpiresAtUtc) {
			continue
		}
		if isWildcardAddr(lr.Address) {
			continue
		}
		if strings.TrimSpace(lr.InboundPorts) == "" {
			addrs = append(addrs, lr.Address)
			continue
		}
		ports := parseValidPorts(lr.InboundPorts)
		if len(ports) == 0 {
			continue
		}
		portSet := strings.Join(ports, ", ")
		protos := []string{"tcp"}
		switch strings.ToLower(strings.TrimSpace(lr.Protocol)) {
		case "udp":
			protos = []string{"udp"}
		case "tcpudp", "any", "*", "":
			protos = []string{"tcp", "udp"}
		}
		v4, v6 := splitV4V6Addrs(lr.Address)
		for _, pr := range protos {
			if len(v4) > 0 {
				b.WriteString(fmt.Sprintf("    ip saddr { %s } %s dport { %s } drop comment \"LAN / Port Block\"\n", strings.Join(v4, ", "), pr, portSet))
			}
			if len(v6) > 0 {
				b.WriteString(fmt.Sprintf("    ip6 saddr { %s } %s dport { %s } drop comment \"LAN / Port Block\"\n", strings.Join(v6, ", "), pr, portSet))
			}
		}
	}
	if len(addrs) > 0 {
		emitIpDrops(b, strings.Join(addrs, ","), "saddr", "LAN / Auto-Ban Block")
	}
}

func emitGlobalPreRules(b *strings.Builder, cfg model.ServerConfig) {
	var narrowBlocks []model.GranularRule
	var narrowAllows []model.GranularRule
	var broadAllows []model.GranularRule
	var broadBlocks []model.GranularRule

	for _, ex := range cfg.AppExceptions {
		if ex.Disabled || ex.SubjectKind != model.SubjectGlobal || ex.PolicyKind != model.PolicyRuleList {
			continue
		}
		for _, gr := range ex.Rules {
			if gr.Disabled || (gr.Direction != model.DirIn && gr.Direction != model.DirInOut) {
				continue
			}
			ports := parseValidPorts(gr.LocalPorts)
			if len(ports) == 0 {
				continue
			}
			if gr.Action == model.ActionAllow {
				if !isWildcardAddr(gr.RemoteAddresses) {
					narrowAllows = append(narrowAllows, gr)
				} else {
					broadAllows = append(broadAllows, gr)
				}
			} else if gr.Action == model.ActionBlock {
				if !isWildcardAddr(gr.RemoteAddresses) {
					narrowBlocks = append(narrowBlocks, gr)
				} else {
					broadBlocks = append(broadBlocks, gr)
				}
			}
		}
	}

	// 1. Explicit Narrow IP Block rules ALWAYS drop first before any Allow
	for _, gr := range narrowBlocks {
		emitGranularPreStatements(b, gr, "drop", "Global Block Port IP")
	}
	// 2. Narrow Allow rules return early from pre_filter and mark conntrack 0x100 for DNAT
	for _, gr := range narrowAllows {
		emitGranularPreStatements(b, gr, "ct mark set 0x100 return", "Docker/Global Allow")
	}
	// 3. Broad Allow rules mark conntrack 0x100 (without returning so explicit Blocks still override)
	for _, gr := range broadAllows {
		emitGranularPreStatements(b, gr, "ct mark set 0x100", "Docker/Global Allow")
	}
	// 4. Explicit Broad Block rules drop directly in prerouting before Docker dstnat
	for _, gr := range broadBlocks {
		emitGranularPreStatements(b, gr, "drop", "Global Block Port")
	}
}

func emitGranularPreStatements(b *strings.Builder, gr model.GranularRule, verdict, comment string) {
	ports := parseValidPorts(gr.LocalPorts)
	if len(ports) == 0 {
		return
	}
	portSet := strings.Join(ports, ", ")
	ifPrefix := ""
	if clean := sanitizeName(gr.InterfaceName); clean != "" {
		ifPrefix = fmt.Sprintf("iifname \"%s\" ", clean)
	}

	protos := []string{"tcp"}
	switch strings.ToLower(strings.TrimSpace(gr.Protocol)) {
	case "udp":
		protos = []string{"udp"}
	case "tcpudp", "any", "*", "":
		protos = []string{"tcp", "udp"}
	}

	var addrPrefixes []string
	if isWildcardAddr(gr.RemoteAddresses) {
		addrPrefixes = []string{""}
	} else {
		v4, v6 := splitV4V6Addrs(gr.RemoteAddresses)
		if len(v4) > 0 {
			addrPrefixes = append(addrPrefixes, fmt.Sprintf("ip saddr { %s } ", strings.Join(v4, ", ")))
		}
		if len(v6) > 0 {
			addrPrefixes = append(addrPrefixes, fmt.Sprintf("ip6 saddr { %s } ", strings.Join(v6, ", ")))
		}
	}

	for _, ap := range addrPrefixes {
		for _, pr := range protos {
			b.WriteString(fmt.Sprintf("    %s%s%s dport { %s } %s comment \"%s\"\n", ifPrefix, ap, pr, portSet, verdict, comment))
		}
	}
}

func emitIcmpPingRules(b *strings.Builder, mode string) {
	switch mode {
	case "BlockAll":
		b.WriteString("    icmp type echo-request drop comment \"Block All Ping\"\n")
		b.WriteString("    icmpv6 type echo-request drop comment \"Block All Ping6\"\n")
	case "BlockInternet":
		b.WriteString("    ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } icmp type echo-request accept comment \"Allow LAN Ping\"\n")
		b.WriteString("    icmp type echo-request drop comment \"Block Internet Ping\"\n")
		b.WriteString("    ip6 saddr { fe80::/10, fc00::/7 } icmpv6 type echo-request accept comment \"Allow LAN Ping6\"\n")
		b.WriteString("    icmpv6 type echo-request drop comment \"Block Internet Ping6\"\n")
	}
}

func emitDockerForwardRules(b *strings.Builder, dockerRules []model.DockerContainerRule) {
	for _, dr := range dockerRules {
		if !dr.Enabled {
			continue
		}
		v4, v6 := splitV4V6Addrs(dr.Address)
		if len(v4) == 0 && len(v6) == 0 {
			continue
		}
		if strings.TrimSpace(dr.BlockRemoteIps) != "" {
			bv4, bv6 := splitV4V6Addrs(dr.BlockRemoteIps)
			if len(v4) > 0 && len(bv4) > 0 {
				cSet, rSet := strings.Join(v4, ", "), strings.Join(bv4, ", ")
				b.WriteString(fmt.Sprintf("    ip saddr { %s } ip daddr { %s } drop comment \"Docker Block Remote IP\"\n", cSet, rSet))
				b.WriteString(fmt.Sprintf("    ip daddr { %s } ip saddr { %s } drop comment \"Docker Block Remote IP In\"\n", cSet, rSet))
			}
			if len(v6) > 0 && len(bv6) > 0 {
				cSet, rSet := strings.Join(v6, ", "), strings.Join(bv6, ", ")
				b.WriteString(fmt.Sprintf("    ip6 saddr { %s } ip6 daddr { %s } drop comment \"Docker Block6 Remote IP\"\n", cSet, rSet))
				b.WriteString(fmt.Sprintf("    ip6 daddr { %s } ip6 saddr { %s } drop comment \"Docker Block6 Remote IP In\"\n", cSet, rSet))
			}
		}
		if strings.TrimSpace(dr.AllowRemoteIps) != "" {
			av4, av6 := splitV4V6Addrs(dr.AllowRemoteIps)
			if len(v4) > 0 && len(av4) > 0 {
				cSet, rSet := strings.Join(v4, ", "), strings.Join(av4, ", ")
				b.WriteString(fmt.Sprintf("    ip saddr { %s } ip daddr { %s } accept comment \"Docker Allow Remote IP\"\n", cSet, rSet))
				b.WriteString(fmt.Sprintf("    ip daddr { %s } ip saddr { %s } accept comment \"Docker Allow Remote IP In\"\n", cSet, rSet))
			}
			if len(v6) > 0 && len(av6) > 0 {
				cSet, rSet := strings.Join(v6, ", "), strings.Join(av6, ", ")
				b.WriteString(fmt.Sprintf("    ip6 saddr { %s } ip6 daddr { %s } accept comment \"Docker Allow6 Remote IP\"\n", cSet, rSet))
				b.WriteString(fmt.Sprintf("    ip6 daddr { %s } ip6 saddr { %s } accept comment \"Docker Allow6 Remote IP In\"\n", cSet, rSet))
			}
		}
		switch dr.OutboundPolicy {
		case "BlockAll":
			if len(v4) > 0 {
				set := strings.Join(v4, ", ")
				b.WriteString(fmt.Sprintf("    ip saddr { %s } drop comment \"Docker BlockAll Out\"\n", set))
				b.WriteString(fmt.Sprintf("    ip daddr { %s } drop comment \"Docker BlockAll In\"\n", set))
			}
			if len(v6) > 0 {
				set := strings.Join(v6, ", ")
				b.WriteString(fmt.Sprintf("    ip6 saddr { %s } drop comment \"Docker BlockAll6 Out\"\n", set))
				b.WriteString(fmt.Sprintf("    ip6 daddr { %s } drop comment \"Docker BlockAll6 In\"\n", set))
			}
		case "BlockInternet":
			if len(v4) > 0 {
				set := strings.Join(v4, ", ")
				b.WriteString(fmt.Sprintf("    ip saddr { %s } ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept comment \"Docker Allow LAN\"\n", set))
				b.WriteString(fmt.Sprintf("    ip saddr { %s } drop comment \"Docker Block Internet\"\n", set))
			}
			if len(v6) > 0 {
				set := strings.Join(v6, ", ")
				b.WriteString(fmt.Sprintf("    ip6 saddr { %s } ip6 daddr { fe80::/10, fc00::/7 } accept comment \"Docker Allow LAN6\"\n", set))
				b.WriteString(fmt.Sprintf("    ip6 saddr { %s } drop comment \"Docker Block Internet6\"\n", set))
			}
		case "AllowAll":
			if len(v4) > 0 {
				b.WriteString(fmt.Sprintf("    ip saddr { %s } accept comment \"Docker Allow Out\"\n", strings.Join(v4, ", ")))
			}
			if len(v6) > 0 {
				b.WriteString(fmt.Sprintf("    ip6 saddr { %s } accept comment \"Docker Allow6 Out\"\n", strings.Join(v6, ", ")))
			}
		}
	}
}

func emitDockerDefaultForwardRules(b *strings.Builder, defPolicy string) {
	switch defPolicy {
	case "BlockAll":
		b.WriteString("    iifname \"docker*\" drop comment \"Docker Default BlockAll\"\n")
		b.WriteString("    iifname \"br-*\" drop comment \"Docker Default BlockAll\"\n")
	case "BlockInternet":
		for _, pfx := range []string{"docker*", "br-*"} {
			b.WriteString(fmt.Sprintf("    iifname \"%s\" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept comment \"Docker Default Allow LAN\"\n", pfx))
			b.WriteString(fmt.Sprintf("    iifname \"%s\" ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop comment \"Docker Default Block Internet\"\n", pfx))
			b.WriteString(fmt.Sprintf("    iifname \"%s\" ip6 daddr { fe80::/10, fc00::/7 } accept comment \"Docker Default Allow LAN6\"\n", pfx))
			b.WriteString(fmt.Sprintf("    iifname \"%s\" ip6 daddr != { fe80::/10, fc00::/7 } drop comment \"Docker Default Block Internet6\"\n", pfx))
		}
	}
}

func emitIpDrops(b *strings.Builder, addrList, field, comment string) {
	v4, v6 := splitV4V6Addrs(addrList)
	if len(v4) > 0 {
		b.WriteString(fmt.Sprintf("    ip %s { %s } drop comment \"%s\"\n", field, strings.Join(v4, ", "), comment))
	}
	if len(v6) > 0 {
		b.WriteString(fmt.Sprintf("    ip6 %s { %s } drop comment \"%s\"\n", field, strings.Join(v6, ", "), comment))
	}
}

func isWildcardAddr(s string) bool {
	t := strings.TrimSpace(s)
	return t == "" || t == "*" || strings.EqualFold(t, "any") || strings.EqualFold(t, "Anywhere")
}

func splitV4V6Addrs(spec string) (v4 []string, v6 []string) {
	for _, tok := range strings.Split(spec, ",") {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if strings.EqualFold(t, "LocalSubnet") || strings.EqualFold(t, "LAN") {
			v4 = append(v4, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
			continue
		}
		if strings.Contains(t, "/") {
			ip, _, err := net.ParseCIDR(t)
			if err != nil {
				continue
			}
			if ip.To4() != nil {
				v4 = append(v4, t)
			} else {
				v6 = append(v6, t)
			}
		} else if ip := net.ParseIP(t); ip != nil {
			if ip.To4() != nil {
				v4 = append(v4, ip.To4().String())
			} else {
				v6 = append(v6, ip.String())
			}
		}
	}
	return v4, v6
}

func parseValidPorts(portList string) []string {
	var valid []string
	for _, tok := range strings.Split(portList, ",") {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if strings.Contains(t, "-") || strings.Contains(t, ":") {
			t = strings.ReplaceAll(t, ":", "-")
			parts := strings.SplitN(t, "-", 2)
			p1, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			p2, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if e1 == nil && e2 == nil && p1 > 0 && p2 <= 65535 && p1 <= p2 {
				valid = append(valid, fmt.Sprintf("%d-%d", p1, p2))
			}
		} else if p, err := strconv.Atoi(t); err == nil && p > 0 && p <= 65535 {
			valid = append(valid, strconv.Itoa(p))
		}
	}
	return valid
}

func emitPortDrops(b *strings.Builder, portList, comment string) {
	valid := parseValidPorts(portList)
	if len(valid) > 0 {
		set := strings.Join(valid, ", ")
		b.WriteString(fmt.Sprintf("    tcp dport { %s } drop comment \"%s\"\n", set, comment))
		b.WriteString(fmt.Sprintf("    udp dport { %s } drop comment \"%s\"\n", set, comment))
	}
}

func sanitizeName(s string) string {
	var out strings.Builder
	for _, r := range strings.TrimSpace(s) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			out.WriteRune(r)
		}
	}
	return out.String()
}
