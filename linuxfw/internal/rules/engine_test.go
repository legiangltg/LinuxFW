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
