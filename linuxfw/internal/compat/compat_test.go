package compat

import (
	"strings"
	"testing"

	"linuxfw/internal/model"
)

func TestParseUfwStatusToRules(t *testing.T) {
	raw := `Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 8080/tcp                   ALLOW IN    Anywhere                   # web
[ 2] 22/tcp                     ALLOW IN    192.168.1.0/24
[ 3] Anywhere                   DENY OUT    198.51.100.5               # bad host
`
	apps, lans := ParseUfwStatusToRules(raw)
	if len(apps) != 1 || len(apps[0].Rules) != 2 {
		t.Fatalf("expected 2 granular port rules imported, got %+v", apps)
	}
	if apps[0].Rules[0].LocalPorts != "8080" || apps[0].Rules[0].Protocol != "tcp" {
		t.Fatalf("unexpected rule 0: %+v", apps[0].Rules[0])
	}
	if apps[0].Rules[1].RemoteAddresses != "192.168.1.0/24" {
		t.Fatalf("unexpected rule 1 CIDR: %+v", apps[0].Rules[1])
	}
	if len(lans) != 1 || lans[0].Address != "198.51.100.5" || lans[0].OutboundAction != "Block" {
		t.Fatalf("unexpected lan deny rule: %+v", lans)
	}
}

func TestParseFirewalldListAll(t *testing.T) {
	raw := `public (active)
  services: ssh http
  ports: 8080/tcp 9090/udp
  sources: 10.0.0.5
  rich rules:
	rule family="ipv4" source address="203.0.113.10" port port="3306" protocol="tcp" reject
`
	apps, lans := ParseFirewalldListAll(raw, resolveFirewalldServicePorts)
	if len(apps) != 1 || len(apps[0].Rules) != 5 {
		t.Fatalf("expected 5 firewalld rules (ssh,http,8080,9090,rich), got %+v", apps)
	}
	if len(lans) != 1 || lans[0].Address != "10.0.0.5" || lans[0].InboundAction != "Allow" {
		t.Fatalf("unexpected firewalld sources: %+v", lans)
	}
}

func TestDeduplicateUfwIPv4AndIPv6AndShowAdded(t *testing.T) {
	ufwStatus := `Status: active
[ 1] 8080/tcp                   ALLOW IN    Anywhere                   # web
[ 2] 8080/tcp (v6)              ALLOW IN    Anywhere (v6)              # web
`
	ufwAdded := `Added user rules (see 'ufw status' for running firewall):
ufw allow 8080/tcp
ufw allow 22/tcp
`
	var cfg model.ServerConfig
	a1, l1 := ParseUfwStatusToRules(ufwStatus)
	added1 := mergeAppExceptions(&cfg, a1) + mergeLanRules(&cfg, l1)
	DeduplicateConfigRules(&cfg)
	if added1 == 0 || len(cfg.AppExceptions) != 1 || len(cfg.AppExceptions[0].Rules) != 1 {
		t.Fatalf("expected IPv4+IPv6 8080/tcp to deduplicate to 1 rule, got %+v", cfg.AppExceptions)
	}

	// Simulate second sync when ufw is disabled and falls back to ufw show added
	a2, l2 := ParseUfwShowAddedToRules(ufwAdded)
	added2 := mergeAppExceptions(&cfg, a2) + mergeLanRules(&cfg, l2)
	if added2 != 1 || len(cfg.AppExceptions[0].Rules) != 2 {
		t.Fatalf("expected only 22/tcp added without duplicating 8080/tcp, got added2=%d rules=%+v", added2, cfg.AppExceptions[0].Rules)
	}
}

func TestSyncNativeChangesUfwAndFirewalld(t *testing.T) {
	var cmds []string
	runner := func(name string, args ...string) ([]byte, error) {
		full := name + " " + strings.Join(args, " ")
		cmds = append(cmds, full)
		if strings.Contains(full, "ufw show added") {
			return []byte("Added user rules:\nufw allow 8080/tcp\n"), nil
		}
		if strings.Contains(full, "--list-all") {
			return []byte("public (active)\n  services: ssh cockpit\n  ports: 9090/tcp\n  sources: 10.0.0.5\n  rich rules:\n"), nil
		}
		return []byte("OK"), nil
	}

	prevCfg := model.ServerConfig{
		AppExceptions: []model.AppException{
			{
				ID: "ufw-imported-global", SubjectKind: model.SubjectGlobal, Target: "*", PolicyKind: model.PolicyRuleList,
				Rules: []model.GranularRule{
					{ID: "u1", Name: "[UFW]", Action: model.ActionAllow, Direction: model.DirIn, Protocol: "tcp", LocalPorts: "8080", NativeBackend: "ufw"},
				},
			},
			{
				ID: "firewalld-imported-global", SubjectKind: model.SubjectGlobal, Target: "*", PolicyKind: model.PolicyRuleList,
				Rules: []model.GranularRule{
					{ID: "f1", Name: "[firewalld] service: cockpit", Action: model.ActionAllow, Direction: model.DirIn, Protocol: "tcp", LocalPorts: "9090", NativeBackend: "firewalld"},
				},
			},
		},
		LanRules: []model.LanIpRule{
			{ID: "l1", Enabled: true, Address: "10.0.0.5", Protocol: "any", InboundAction: "Allow", OutboundAction: "Default", Note: "[firewalld source]", NativeBackend: "firewalld"},
		},
	}

	// Simulate: delete UFW 8080, delete firewalld cockpit, delete firewalld source 10.0.0.5, create new UFW rule 8443/tcp
	newCfg := model.ServerConfig{
		AppExceptions: []model.AppException{
			{
				ID: "ufw-imported-global", SubjectKind: model.SubjectGlobal, Target: "*", PolicyKind: model.PolicyRuleList,
				Rules: []model.GranularRule{
					{ID: "u2", Name: "HTTPS Alt", Action: model.ActionAllow, Direction: model.DirIn, Protocol: "tcp", LocalPorts: "8443", NativeBackend: "ufw"},
				},
			},
		},
	}

	err := SyncNativeChangesWithRunner(prevCfg, newCfg, runner, BackendAvailability{HasUfw: true, HasFirewalld: true, FirewalldActive: false})
	if err != nil {
		t.Fatalf("unexpected sync error: %v", err)
	}
	joined := strings.Join(cmds, "\n")
	if !strings.Contains(joined, "ufw --force delete allow 8080/tcp") {
		t.Fatalf("expected UFW 8080 deletion command, got:\n%s", joined)
	}
	if !strings.Contains(joined, "ufw allow in from any to any port 8443 proto tcp") {
		t.Fatalf("expected UFW 8443 add command, got:\n%s", joined)
	}
	if !strings.Contains(joined, "firewall-offline-cmd --remove-service=cockpit") {
		t.Fatalf("expected firewalld remove-service=cockpit command, got:\n%s", joined)
	}
	if !strings.Contains(joined, "firewall-offline-cmd --remove-source=10.0.0.5") {
		t.Fatalf("expected firewalld remove-source=10.0.0.5 command, got:\n%s", joined)
	}
}
