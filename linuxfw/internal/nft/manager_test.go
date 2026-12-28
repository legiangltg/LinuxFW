package nft

import (
	"strings"
	"testing"

	"linuxfw/internal/model"
)

func TestBuildRulesetIncludesDockerPreroutingAndForward(t *testing.T) {
	cfg := model.ServerConfig{
		Mode:             model.ModeNormal,
		ProtectedSshPort: 22,
		Blocklists: model.BlocklistConfig{
			EnableBlocklists:    true,
			EnablePortBlocklist: true,
			CustomBlockedPorts:  "445",
		},
		AppExceptions: []model.AppException{
			{
				ID:          "global-ports",
				SubjectKind: model.SubjectGlobal,
				Target:      "*",
				PolicyKind:  model.PolicyRuleList,
				Rules: []model.GranularRule{
					{ID: "r-allow-lan", Action: model.ActionAllow, Direction: model.DirIn, Protocol: "tcp", RemoteAddresses: "192.168.1.50", LocalPorts: "3500"},
					{ID: "r-block-3500", Action: model.ActionBlock, Direction: model.DirIn, Protocol: "tcp", LocalPorts: "3500"},
					{ID: "r-allow-3000", Action: model.ActionAllow, Direction: model.DirIn, Protocol: "tcp", LocalPorts: "3000"},
				},
			},
		},
	}

	rs := BuildRuleset(cfg, 100)
	if !strings.Contains(rs, "type filter hook prerouting priority -150") {
		t.Fatalf("expected prerouting priority -150 before Docker dstnat, got:\n%s", rs)
	}
	if !strings.Contains(rs, "type filter hook forward priority -10") {
		t.Fatalf("expected forward priority -10 before Docker FORWARD, got:\n%s", rs)
	}
	if !strings.Contains(rs, "ct status dnat ct mark 0x100 accept") {
		t.Fatalf("expected forward DNAT conntrack mark accept rule, got:\n%s", rs)
	}
	if !strings.Contains(rs, "ip saddr { 192.168.1.50 } tcp dport { 3500 } ct mark set 0x100 return") {
		t.Fatalf("expected narrow allow return before block in pre_filter, got:\n%s", rs)
	}
	if !strings.Contains(rs, "tcp dport { 3500 } drop comment \"Global Block Port\"") {
		t.Fatalf("expected explicit 3500 block in pre_filter, got:\n%s", rs)
	}

	// Rate limit & Auto-Ban LAN IP rule
	cfg.EnableRawSocketBlock = true
	cfg.AppExceptions[0].Rules = append(cfg.AppExceptions[0].Rules, model.GranularRule{
		ID: "rl-1", Action: model.ActionAllow, Direction: model.DirIn, Protocol: "tcp", LocalPorts: "8080", RateLimit: "6/30s",
	})
	cfg.LanRules = append(cfg.LanRules, model.LanIpRule{
		ID: "autoban-1", Enabled: true, Address: "198.51.100.77", InboundAction: "Block", OutboundAction: "Block",
	})
	rs2 := BuildRuleset(cfg, 100)
	if !strings.Contains(rs2, "set lfw_rl4_0") || !strings.Contains(rs2, "limit rate over 12/minute burst 6 packets") {
		t.Fatalf("expected nft rate limit set and rule for 6/30s, got:\n%s", rs2)
	}
	if !strings.Contains(rs2, "ip saddr { 198.51.100.77 } drop") {
		t.Fatalf("expected blocked IP pre-drop rule, got:\n%s", rs2)
	}
	if !strings.Contains(rs2, "meta l4proto != { tcp, udp, icmp, ipv6-icmp } drop") {
		t.Fatalf("expected raw socket drop rule, got:\n%s", rs2)
	}

	// ICMP Ping & Docker Container Rules
	cfg.IcmpPingMode = "BlockInternet"
	cfg.DockerRules = []model.DockerContainerRule{
		{ID: "d1", Enabled: true, ContainerName: "db", Address: "172.17.0.5", OutboundPolicy: "BlockInternet"},
		{ID: "d2", Enabled: true, ContainerName: "mal", Address: "172.18.0.0/16", OutboundPolicy: "BlockAll"},
	}
	rs3 := BuildRuleset(cfg, 100)
	if !strings.Contains(rs3, "icmp type echo-request drop comment \"Block Internet Ping\"") || !strings.Contains(rs3, "Allow LAN Ping") {
		t.Fatalf("expected BlockInternet ICMP ping rules, got:\n%s", rs3)
	}
	if !strings.Contains(rs3, "ip saddr { 172.17.0.5 } drop comment \"Docker Block Internet\"") || !strings.Contains(rs3, "ip saddr { 172.18.0.0/16 } drop comment \"Docker BlockAll Out\"") {
		t.Fatalf("expected Docker container forward rules, got:\n%s", rs3)
	}

	// Port-specific LanIpRule Block must emit in pre_filter before Docker/Global Allow
	cfg.LanRules = append(cfg.LanRules, model.LanIpRule{
		ID: "lan-port-block", Enabled: true, Address: "203.0.113.9", Protocol: "tcp", InboundAction: "Block", InboundPorts: "3000",
	})
	rs4 := BuildRuleset(cfg, 100)
	blockIdx := strings.Index(rs4, "ip saddr { 203.0.113.9 } tcp dport { 3000 } drop comment \"LAN / Port Block\"")
	allowIdx := strings.Index(rs4, "tcp dport { 3000 } ct mark set 0x100")
	if blockIdx < 0 || allowIdx < 0 || blockIdx > allowIdx {
		t.Fatalf("expected port-specific LAN block before Global Allow in pre_filter, got:\n%s", rs4)
	}

	// DockerDefaultOutbound=BlockInternet emits default docker*/br-* internet drop
	cfg.DockerDefaultOutbound = "BlockInternet"
	rs5 := BuildRuleset(cfg, 100)
	if !strings.Contains(rs5, "Docker Default Block Internet") {
		t.Fatalf("expected Docker Default Block Internet rules in forward chain, got:\n%s", rs5)
	}
}
