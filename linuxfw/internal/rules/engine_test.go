package rules

import (
	"testing"
	"time"

	"linuxfw/internal/model"
)

func TestEvaluatePerAppAndPriority(t *testing.T) {
	cfg := DefaultConfig(22)
	cfg.AppExceptions = append(cfg.AppExceptions,
		model.AppException{
			ID:          "allow-curl",
			SubjectKind: model.SubjectExe,
			Target:      "/usr/bin/curl",
			PolicyKind:  model.PolicyOnlyPorts,
			OutTcpPorts: "443",
		},
		model.AppException{
			ID:          "block-python",
			SubjectKind: model.SubjectExe,
			Target:      "/usr/bin/python3",
			PolicyKind:  model.PolicyHardBlock,
		},
		model.AppException{
			ID:          "granular-node",
			SubjectKind: model.SubjectExe,
			Target:      "/usr/bin/node",
			PolicyKind:  model.PolicyRuleList,
			Rules: []model.GranularRule{
				{
					ID:              "node-api",
					Action:          model.ActionAllow,
					Direction:       model.DirOut,
					Protocol:        "tcp",
					RemoteAddresses: "1.1.1.1",
					RemotePorts:     "443",
				},
			},
		},
	)

	now := time.Now().UTC()

	// 1. curl allowed on 443, blocked on 80
	r1 := Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "8.8.8.8", RemotePort: 443, ExePath: "/usr/bin/curl"}, now)
	if !r1.Allow {
		t.Fatalf("expected curl 443 allow, got %+v", r1)
	}
	r2 := Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "8.8.8.8", RemotePort: 80, ExePath: "/usr/bin/curl"}, now)
	if r2.Allow {
		t.Fatalf("expected curl 80 block, got %+v", r2)
	}

	// 2. python3 hard blocked even on LAN if LANRule doesn't override
	r3 := Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "8.8.8.8", RemotePort: 443, ExePath: "/usr/bin/python3"}, now)
	if r3.Allow {
		t.Fatalf("expected python3 hard block, got %+v", r3)
	}

	// 3. node 3-condition rule: App + IP + Port
	r4 := Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "1.1.1.1", RemotePort: 443, ExePath: "/usr/bin/node"}, now)
	if !r4.Allow {
		t.Fatalf("expected node 1.1.1.1:443 allow, got %+v", r4)
	}
	r5 := Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "9.9.9.9", RemotePort: 443, ExePath: "/usr/bin/node"}, now)
	if r5.Allow {
		t.Fatalf("expected node 9.9.9.9:443 block, got %+v", r5)
	}

	// 4. Hash guard blocks tampered executable
	cfg.EnableExeHashGuard = true
	cfg.AppExceptions[len(cfg.AppExceptions)-3].ExpectedSha256 = "aaaa"
	r6 := Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "8.8.8.8", RemotePort: 443, ExePath: "/usr/bin/curl", ExeSha256: "bbbb"}, now)
	if r6.Allow {
		t.Fatalf("expected hash mismatch block, got %+v", r6)
	}
}

func TestEvaluateScheduleOvernight(t *testing.T) {
	sr := model.ScheduleRule{
		ID:              "sched-1",
		Enabled:         true,
		Action:          model.ActionBlock,
		SubjectKind:     model.SubjectExe,
		Target:          "/usr/bin/wget",
		Direction:       model.DirOut,
		Protocol:        "tcp",
		Kind:            "RecurringDays",
		OutsideBehavior: "Opposite",
		StartSeconds:    22 * 3600,
		EndSeconds:      2 * 3600,
		DaysMask:        1 << uint(time.Friday),
	}
	night := time.Date(2026, 12, 25, 23, 30, 0, 0, time.Local)
	if !IsScheduleActiveAt(sr, night) {
		t.Fatalf("expected Friday 23:30 active")
	}
	earlySat := time.Date(2026, 12, 26, 1, 15, 0, 0, time.Local)
	if !IsScheduleActiveAt(sr, earlySat) {
		t.Fatalf("expected Saturday 01:15 overnight active")
	}
	laterSat := time.Date(2026, 12, 26, 4, 0, 0, 0, time.Local)
	if IsScheduleActiveAt(sr, laterSat) {
		t.Fatalf("expected Saturday 04:00 inactive")
	}
}

func TestGranularRuleDisabledAndTcpUdp(t *testing.T) {
	cfg := DefaultConfig(22)
	cfg.AppExceptions = append(cfg.AppExceptions, model.AppException{
		ID:          "global-ports",
		SubjectKind: model.SubjectGlobal,
		Target:      "*",
		PolicyKind:  model.PolicyRuleList,
		Rules: []model.GranularRule{
			{
				ID:         "r-enabled",
				Action:     model.ActionAllow,
				Direction:  model.DirIn,
				Protocol:   "tcpudp",
				LocalPorts: "8080",
			},
			{
				ID:         "r-disabled",
				Disabled:   true,
				Action:     model.ActionAllow,
				Direction:  model.DirIn,
				Protocol:   "tcp",
				LocalPorts: "9090",
			},
		},
	})
	now := time.Now().UTC()
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "8.8.8.8", LocalPort: 8080}, now).Allow {
		t.Fatalf("expected 8080/tcp allowed by tcpudp rule")
	}
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "UDP", RemoteIP: "8.8.8.8", LocalPort: 8080}, now).Allow {
		t.Fatalf("expected 8080/udp allowed by tcpudp rule")
	}
	if Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "8.8.8.8", LocalPort: 9090}, now).Allow {
		t.Fatalf("expected disabled 9090 rule not to allow packet")
	}

	// Forwarded Docker Inbound from Internet on 3500 blocked in Normal mode; container Outbound allowed
	if Evaluate(cfg, model.PacketContext{Direction: model.DirIn, IsForwarded: true, Protocol: "TCP", RemoteIP: "8.8.8.8", LocalPort: 3500}, now).Allow {
		t.Fatalf("expected unallowed forwarded Docker inbound 3500 from Internet blocked")
	}
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirOut, IsForwarded: true, Protocol: "TCP", RemoteIP: "8.8.8.8", RemotePort: 443}, now).Allow {
		t.Fatalf("expected forwarded Docker container outbound allowed in Normal mode")
	}

	// Raw socket blocking
	cfg.EnableRawSocketBlock = true
	if Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "RAW", RemoteIP: "8.8.8.8"}, now).Allow {
		t.Fatalf("expected RAW protocol blocked when EnableRawSocketBlock=true")
	}
}

func TestAutoBanSafetyAndTimezoneScheduleAndRateLimit(t *testing.T) {
	cfg := DefaultConfig(22)
	cfg.AutoBan.Enabled = true
	cfg.AutoBan.WhitelistIps = "203.0.113.50, 198.51.100.0/24"

	if ShouldAutoBanIp(cfg, "127.0.0.1") || ShouldAutoBanIp(cfg, "192.168.1.25") || ShouldAutoBanIp(cfg, "10.0.0.5") {
		t.Fatalf("expected loopback and LAN protected from auto-ban when AllowBanLan=false")
	}
	if ShouldAutoBanIp(cfg, "203.0.113.50") || ShouldAutoBanIp(cfg, "198.51.100.77") {
		t.Fatalf("expected whitelisted IP/CIDR protected from auto-ban")
	}
	if !ShouldAutoBanIp(cfg, "8.8.4.4") {
		t.Fatalf("expected non-whitelisted public IP to be eligible for auto-ban")
	}
	cfg.AutoBan.AllowBanLan = true
	if !ShouldAutoBanIp(cfg, "192.168.1.25") {
		t.Fatalf("expected LAN IP eligible when AllowBanLan=true")
	}

	// Schedule with UtcOffsetMinutes=+420 (UTC+7): 08:00-10:00 UTC+7 = 01:00-03:00 UTC
	offset := 420
	sr := model.ScheduleRule{
		ID:               "tz-1",
		Enabled:          true,
		Kind:             "RecurringDays",
		StartSeconds:     8 * 3600,
		EndSeconds:       10 * 3600,
		DaysMask:         1 << uint(time.Monday),
		UtcOffsetMinutes: &offset,
	}
	mon0830Utc7 := time.Date(2026, 12, 28, 1, 30, 0, 0, time.UTC) // Monday 08:30 UTC+7
	if !IsScheduleActiveAt(sr, mon0830Utc7) {
		t.Fatalf("expected Monday 01:30 UTC (08:30 UTC+7) active")
	}
	mon1200Utc7 := time.Date(2026, 12, 28, 5, 0, 0, 0, time.UTC) // Monday 12:00 UTC+7
	if IsScheduleActiveAt(sr, mon1200Utc7) {
		t.Fatalf("expected Monday 05:00 UTC (12:00 UTC+7) inactive")
	}

	// Per-App RateLimiter test
	rl := NewRateLimiter()
	cfg.AppExceptions = append(cfg.AppExceptions, model.AppException{
		ID:          "app-rl",
		SubjectKind: model.SubjectExe,
		Target:      "/usr/bin/app",
		PolicyKind:  model.PolicyRuleList,
		Rules: []model.GranularRule{
			{ID: "gr-rl", Action: model.ActionAllow, Direction: model.DirOut, Protocol: "tcp", RemotePorts: "443", RateLimit: "2/10s"},
		},
	})
	pkt := model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "1.1.1.1", RemotePort: 443, ExePath: "/usr/bin/app"}
	baseRes := Evaluate(cfg, pkt, mon0830Utc7)
	if !rl.Enforce(cfg, pkt, baseRes, mon0830Utc7).Allow || !rl.Enforce(cfg, pkt, baseRes, mon0830Utc7.Add(time.Second)).Allow {
		t.Fatalf("expected first 2 hits under 2/10s rate limit allowed")
	}
	if rl.Enforce(cfg, pkt, baseRes, mon0830Utc7.Add(2*time.Second)).Allow {
		t.Fatalf("expected 3rd hit within 10s rate limit dropped")
	}

	// DockerDefaultOutbound=BlockInternet
	cfg.DockerDefaultOutbound = "BlockInternet"
	if Evaluate(cfg, model.PacketContext{Direction: model.DirOut, IsForwarded: true, Protocol: "TCP", RemoteIP: "8.8.8.8", RemotePort: 443}, mon0830Utc7).Allow {
		t.Fatalf("expected unconfigured Docker container Internet outbound blocked when DockerDefaultOutbound=BlockInternet")
	}
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirOut, IsForwarded: true, Protocol: "TCP", RemoteIP: "192.168.10.5", RemotePort: 5432}, mon0830Utc7).Allow {
		t.Fatalf("expected Docker container LAN outbound allowed when DockerDefaultOutbound=BlockInternet")
	}
}

func TestStrictDefaultDenyLanAndUnpromptedPorts(t *testing.T) {
	cfg := DefaultConfig(22)
	if cfg.AllowLocalSubnet {
		t.Fatalf("expected AllowLocalSubnet=false by default (strict default)")
	}
	now := time.Now().UTC()
	if Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "192.168.1.50", LocalPort: 8080}, now).Allow {
		t.Fatalf("expected unconfigured LAN inbound blocked when AllowLocalSubnet=false")
	}
	if Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "172.16.10.2", RemotePort: 5432, ExePath: "/usr/bin/python3"}, now).Allow {
		t.Fatalf("expected unconfigured LAN outbound blocked when AllowLocalSubnet=false")
	}
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "203.0.113.5", LocalPort: 22}, now).Allow {
		t.Fatalf("expected ProtectedSshPort 22 still allowed even when AllowLocalSubnet=false")
	}
	for _, ex := range cfg.AppExceptions {
		if ex.ID != "sys-sshd" && ex.ID != "sys-ssh-service" {
			t.Fatalf("unexpected auto-allowed system exception in strict default config: %s", ex.ID)
		}
	}
}

func TestDirectionalBlockAllLanAndInternet(t *testing.T) {
	cfg := DefaultConfig(22)
	cfg.BlockAllLanInbound = true
	cfg.BlockAllInternetOutbound = true
	cfg.AppExceptions = append(cfg.AppExceptions, model.AppException{
		ID:          "allow-nginx",
		SubjectKind: model.SubjectExe,
		Target:      "/usr/sbin/nginx",
		PolicyKind:  model.PolicyNoRestrictions,
	})
	now := time.Now().UTC()

	// LAN Inbound blocked even for NoRestrictions app, while Protected SSH 22 stays allowed
	if Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "172.16.1.5", LocalPort: 7655, ExePath: "/usr/sbin/nginx"}, now).Allow {
		t.Fatalf("expected BlockAllLanInbound to block LAN inbound even with app whitelist")
	}
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "172.16.1.5", LocalPort: 22}, now).Allow {
		t.Fatalf("expected ProtectedSshPort 22 allowed even when BlockAllLanInbound=true")
	}
	// Internet Inbound allowed for nginx, while Internet Outbound blocked
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "8.8.8.8", LocalPort: 443, ExePath: "/usr/sbin/nginx"}, now).Allow {
		t.Fatalf("expected Internet inbound allowed when only BlockAllLanInbound=true")
	}
	if Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", RemoteIP: "8.8.8.8", RemotePort: 443, ExePath: "/usr/sbin/nginx"}, now).Allow {
		t.Fatalf("expected BlockAllInternetOutbound to block Internet outbound even with NoRestrictions")
	}
}

func TestDockerContainerMultiIpAndLanOnly(t *testing.T) {
	cfg := DefaultConfig(22)
	cfg.DockerRules = append(cfg.DockerRules, model.DockerContainerRule{
		ID:             "doc-1",
		Enabled:        true,
		ContainerName:  "web",
		Address:        "172.17.0.5",
		OutboundPolicy: "BlockInternet",
		AllowRemoteIps: "1.1.1.1,8.8.4.4",
		BlockRemoteIps: "192.168.1.99,45.1.2.3",
	})
	now := time.Now().UTC()

	// Blocked remote IPs take highest precedence (even if LAN or allowed)
	if Evaluate(cfg, model.PacketContext{Direction: model.DirOut, IsForwarded: true, Protocol: "TCP", LocalIP: "172.17.0.5", RemoteIP: "192.168.1.99", RemotePort: 80}, now).Allow {
		t.Fatalf("expected BlockRemoteIps 192.168.1.99 dropped even under BlockInternet LAN allow")
	}
	// Allowed multi-IP passes even under BlockInternet
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirOut, IsForwarded: true, Protocol: "TCP", LocalIP: "172.17.0.5", RemoteIP: "8.8.4.4", RemotePort: 443}, now).Allow {
		t.Fatalf("expected AllowRemoteIps 8.8.4.4 allowed even under BlockInternet")
	}
	// Non-listed Internet blocked, LAN permitted
	if Evaluate(cfg, model.PacketContext{Direction: model.DirOut, IsForwarded: true, Protocol: "TCP", LocalIP: "172.17.0.5", RemoteIP: "9.9.9.9", RemotePort: 443}, now).Allow {
		t.Fatalf("expected unlisted Internet IP blocked under BlockInternet")
	}
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirOut, IsForwarded: true, Protocol: "TCP", LocalIP: "172.17.0.5", RemoteIP: "172.16.10.20", RemotePort: 5432}, now).Allow {
		t.Fatalf("expected LAN IP permitted under BlockInternet")
	}
}

func TestZonePoliciesWithAndWithoutExceptions(t *testing.T) {
	cfg := DefaultConfig(22)
	cfg.OutboundInternetPolicy = model.ZoneBlockWithExceptions
	cfg.InboundLanPolicy = model.ZoneBlockWithExceptions
	cfg.AppExceptions = append(cfg.AppExceptions, model.AppException{
		ID:          "out-apt",
		SubjectKind: model.SubjectGlobal,
		Target:      "*",
		PolicyKind:  model.PolicyRuleList,
		Rules: []model.GranularRule{
			{ID: "gr-http", Action: model.ActionAllow, Direction: model.DirOut, Protocol: "tcp", RemotePorts: "80,443"},
			{ID: "gr-dns", Action: model.ActionAllow, Direction: model.DirOut, Protocol: "udp", RemotePorts: "53"},
		},
	})
	cfg.LanRules = append(cfg.LanRules, model.LanIpRule{
		ID:            "lan-admin",
		Enabled:       true,
		Address:       "172.16.10.143",
		Protocol:      "any",
		InboundAction: "Allow",
	})
	now := time.Now().UTC()

	// Outbound Internet = BlockWithExceptions: allows configured 80/443 + DNS 53, blocks other Internet
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", LocalPort: 45120, RemoteIP: "91.189.91.81", RemotePort: 80}, now).Allow {
		t.Fatalf("expected Outbound TCP 80 allowed under OutboundInternetPolicy=BlockWithExceptions")
	}
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "UDP", LocalPort: 51120, RemoteIP: "8.8.8.8", RemotePort: 53}, now).Allow {
		t.Fatalf("expected Outbound UDP 53 allowed under OutboundInternetPolicy=BlockWithExceptions")
	}
	if Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", LocalPort: 51121, RemoteIP: "8.8.8.8", RemotePort: 8443}, now).Allow {
		t.Fatalf("expected unlisted Outbound port 8443 blocked under BlockWithExceptions")
	}

	// Outbound Internet = BlockAll: blocks even configured 80/443
	cfg.OutboundInternetPolicy = model.ZoneBlockAll
	if Evaluate(cfg, model.PacketContext{Direction: model.DirOut, Protocol: "TCP", LocalPort: 45120, RemoteIP: "91.189.91.81", RemotePort: 80}, now).Allow {
		t.Fatalf("expected Outbound TCP 80 blocked when OutboundInternetPolicy=BlockAll")
	}

	// Inbound LAN = BlockWithExceptions vs AllowAll vs BlockAll
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "172.16.10.143", LocalPort: 8080}, now).Allow {
		t.Fatalf("expected whitelisted LAN IP allowed under InboundLanPolicy=BlockWithExceptions")
	}
	if Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "172.16.10.99", LocalPort: 8080}, now).Allow {
		t.Fatalf("expected non-whitelisted LAN IP blocked under InboundLanPolicy=BlockWithExceptions")
	}
	cfg.InboundLanPolicy = model.ZoneAllowAll
	if !Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "172.16.10.99", LocalPort: 8080}, now).Allow {
		t.Fatalf("expected LAN IP allowed under InboundLanPolicy=AllowAll")
	}
	cfg.InboundLanPolicy = model.ZoneBlockAll
	if Evaluate(cfg, model.PacketContext{Direction: model.DirIn, Protocol: "TCP", RemoteIP: "172.16.10.143", LocalPort: 8080}, now).Allow {
		t.Fatalf("expected even whitelisted LAN IP blocked under InboundLanPolicy=BlockAll")
	}
}
