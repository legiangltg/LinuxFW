package compat

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"linuxfw/internal/model"
)

const DefaultStatePath = "/etc/linuxfw/native_firewall.json"

type NativeState struct {
	TakenOver           bool   `json:"takenOver"`
	UfwInstalled        bool   `json:"ufwInstalled"`
	UfwWasActive        bool   `json:"ufwWasActive"`
	FirewalldInstalled  bool   `json:"firewalldInstalled"`
	FirewalldWasActive  bool   `json:"firewalldWasActive"`
	FirewalldWasEnabled bool   `json:"firewalldWasEnabled"`
	ImportedAlready     bool   `json:"importedAlready"`
	ActiveBackendLabel  string `json:"activeBackendLabel,omitempty"`
}

func LoadState(path string) NativeState {
	raw, err := os.ReadFile(path)
	if err != nil {
		return NativeState{}
	}
	var st NativeState
	_ = json.Unmarshal(raw, &st)
	return st
}

func SaveState(path string, st NativeState) error {
	_ = os.MkdirAll(filepath.Dir(path), 0750)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func DetectBackends() (hasUfw bool, ufwActive bool, hasFwd bool, fwdActive bool, fwdEnabled bool) {
	if _, err := exec.LookPath("ufw"); err == nil {
		hasUfw = true
		out, _ := exec.Command("sh", "-c", "LC_ALL=C ufw status 2>/dev/null || true").Output()
		lo := strings.ToLower(string(out))
		if strings.Contains(lo, "status: active") {
			ufwActive = true
		}
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		hasFwd = true
		if err := exec.Command("firewall-cmd", "--state").Run(); err == nil {
			fwdActive = true
		}
		out, _ := exec.Command("systemctl", "is-enabled", "firewalld").Output()
		if strings.Contains(strings.ToLower(string(out)), "enabled") {
			fwdEnabled = true
		}
	}
	return
}

func BackendSummary(st NativeState) string {
	var parts []string
	if st.UfwWasActive || st.UfwInstalled {
		if st.UfwWasActive {
			parts = append(parts, "ufw")
		}
	}
	if st.FirewalldWasActive || st.FirewalldWasEnabled {
		parts = append(parts, "firewalld")
	}
	if len(parts) == 0 {
		return st.ActiveBackendLabel
	}
	return strings.Join(parts, "+")
}

// ImportAllNativeRules imports rules from ufw and/or firewalld into cfg (idempotently with semantic deduplication).
func ImportAllNativeRules(cfg *model.ServerConfig) (addedApps int, addedLan int) {
	DeduplicateConfigRules(cfg)
	// 1. UFW
	if _, err := exec.LookPath("ufw"); err == nil {
		out, _ := exec.Command("sh", "-c", "LC_ALL=C ufw status numbered 2>/dev/null || true").Output()
		apps, lans := ParseUfwStatusToRules(string(out))
		if len(apps) == 0 && len(lans) == 0 {
			addedOut, _ := exec.Command("sh", "-c", "LC_ALL=C ufw show added 2>/dev/null || true").Output()
			apps2, lans2 := ParseUfwShowAddedToRules(string(addedOut))
			apps = append(apps, apps2...)
			lans = append(lans, lans2...)
		}
		addedApps += mergeAppExceptions(cfg, apps)
		addedLan += mergeLanRules(cfg, lans)
	}

	// 2. firewalld (running or offline)
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		var raw string
		if out, err := exec.Command("sh", "-c", "LC_ALL=C firewall-cmd --list-all 2>/dev/null").Output(); err == nil && len(out) > 0 {
			raw = string(out)
		} else if _, err := exec.LookPath("firewall-offline-cmd"); err == nil {
			out, _ := exec.Command("sh", "-c", "LC_ALL=C firewall-offline-cmd --list-all 2>/dev/null || true").Output()
			raw = string(out)
		}
		if raw != "" {
			apps, lans := ParseFirewalldListAll(raw, resolveFirewalldServicePorts)
			addedApps += mergeAppExceptions(cfg, apps)
			addedLan += mergeLanRules(cfg, lans)
		}
	}
	DeduplicateConfigRules(cfg)
	return
}

// TakeOver suspends active ufw / firewalld AFTER linuxfw nftables rules are active.
func TakeOver(statePath string, cfg *model.ServerConfig, forceImport bool) NativeState {
	st := LoadState(statePath)
	hasUfw, ufwAct, hasFwd, fwdAct, fwdEn := DetectBackends()
	st.UfwInstalled = hasUfw
	st.FirewalldInstalled = hasFwd

	if !st.TakenOver {
		st.UfwWasActive = ufwAct
		st.FirewalldWasActive = fwdAct
		st.FirewalldWasEnabled = fwdEn
		var labels []string
		if ufwAct {
			labels = append(labels, "ufw")
		}
		if fwdAct || fwdEn {
			labels = append(labels, "firewalld")
		}
		if len(labels) == 0 {
			if hasUfw {
				labels = append(labels, "ufw (inactive)")
			} else if hasFwd {
				labels = append(labels, "firewalld (inactive)")
			}
		}
		st.ActiveBackendLabel = strings.Join(labels, "+")
	}

	if !st.ImportedAlready || forceImport {
		ImportAllNativeRules(cfg)
		st.ImportedAlready = true
	}

	if ufwAct {
		_ = exec.Command("ufw", "disable").Run()
	}
	if fwdEn {
		_ = exec.Command("systemctl", "disable", "firewalld").Run()
	}
	if fwdAct {
		_ = exec.Command("systemctl", "stop", "firewalld").Run()
	}
	st.TakenOver = true
	_ = SaveState(statePath, st)
	return st
}

// RestoreNative re-enables previously active ufw and/or firewalld AFTER linuxfw removes its nftables table.
func RestoreNative(statePath string) NativeState {
	st := LoadState(statePath)
	if !st.TakenOver {
		return st
	}
	if st.UfwWasActive {
		_ = exec.Command("ufw", "--force", "enable").Run()
	}
	if st.FirewalldWasEnabled {
		_ = exec.Command("systemctl", "enable", "firewalld").Run()
	}
	if st.FirewalldWasActive {
		_ = exec.Command("systemctl", "start", "firewalld").Run()
	}
	st.TakenOver = false
	_ = SaveState(statePath, st)
	return st
}

var ufwStatusRx = regexp.MustCompile(`^\[\s*\d+\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+?)(?:\s+#\s*(.*))?$`)

func ParseUfwStatusToRules(raw string) ([]model.AppException, []model.LanIpRule) {
	var apps []model.AppException
	var lans []model.LanIpRule
	var rules []model.GranularRule

	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		m := ufwStatusRx.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		toPart := strings.TrimSpace(strings.ReplaceAll(m[1], "(v6)", ""))
		actWord := strings.ToUpper(m[2])
		dirWord := strings.ToUpper(m[3])
		fromPart := strings.TrimSpace(strings.ReplaceAll(m[4], "(v6)", ""))
		comment := strings.TrimSpace(m[5])

		if strings.HasSuffix(strings.ToLower(fromPart), "(out)") {
			dirWord = "OUT"
			fromPart = strings.TrimSpace(fromPart[:len(fromPart)-5])
		}

		var iface string
		toPart, iface = extractIface(toPart, iface)
		fromPart, iface = extractIface(fromPart, iface)

		toAddr, toPort, toProto := splitUfwToken(toPart)
		fromAddr, fromPort, fromProto := splitUfwToken(fromPart)
		proto := toProto
		if proto == "any" {
			proto = fromProto
		}

		act := model.ActionAllow
		rateLimit := ""
		if actWord == "DENY" || actWord == "REJECT" {
			act = model.ActionBlock
		} else if actWord == "LIMIT" {
			rateLimit = "6/30s"
		}
		dir := model.DirIn
		if dirWord == "OUT" {
			dir = model.DirOut
		}

		remoteAddr := fromAddr
		if dir == model.DirOut && !strings.EqualFold(toAddr, "Anywhere") && toAddr != "" {
			remoteAddr = toAddr
		}
		if strings.EqualFold(remoteAddr, "Anywhere") {
			remoteAddr = ""
		}

		portSpec := toPort
		if portSpec == "" {
			portSpec = fromPort
		}

		if portSpec == "" && remoteAddr != "" {
			inAct, outAct := "Default", "Default"
			actStr := string(act)
			if dir == model.DirIn {
				inAct = actStr
			} else {
				outAct = actStr
			}
			lans = append(lans, model.LanIpRule{
				ID:             stableID("ufw-lan", t),
				Enabled:        true,
				Address:        remoteAddr,
				Protocol:       proto,
				InboundAction:  inAct,
				OutboundAction: outAct,
				Note:           tagNote("[UFW]", comment),
				NativeBackend:  "ufw",
			})
			continue
		}

		gr := model.GranularRule{
			ID:              stableID("ufw-gr", t),
			Name:            tagNote("[UFW]", comment),
			Action:          act,
			Direction:       dir,
			Protocol:        proto,
			RemoteAddresses: remoteAddr,
			InterfaceName:   iface,
			RateLimit:       rateLimit,
			NativeBackend:   "ufw",
		}
		if dir == model.DirIn {
			gr.LocalPorts = portSpec
		} else {
			gr.RemotePorts = portSpec
		}
		rules = append(rules, gr)
	}

	if len(rules) > 0 {
		apps = append(apps, model.AppException{
			ID:          "ufw-imported-global",
			SubjectKind: model.SubjectGlobal,
			Target:      "*",
			PolicyKind:  model.PolicyRuleList,
			Rules:       rules,
			Comment:     "Imported from UFW (editable/deletable)",
		})
	}
	return apps, lans
}

func parseUfwShowAddedLine(t string) (ok bool, isLan bool, gr model.GranularRule, lr model.LanIpRule, rawArgs string) {
	if !strings.HasPrefix(t, "ufw ") {
		return false, false, gr, lr, ""
	}
	rawArgs = strings.TrimSpace(strings.TrimPrefix(t, "ufw "))
	fields := strings.Fields(t)
	if len(fields) < 3 {
		return false, false, gr, lr, ""
	}
	act := model.ActionAllow
	rateLimit := ""
	if fields[1] == "deny" || fields[1] == "reject" {
		act = model.ActionBlock
	} else if fields[1] == "limit" {
		rateLimit = "6/30s"
	}
	dir := model.DirIn
	portSpec := ""
	proto := "any"
	remoteAddr := ""
	iface := ""
	comment := ""
	for i := 2; i < len(fields); i++ {
		if strings.EqualFold(fields[i], "comment") {
			if i+1 < len(fields) {
				comment = strings.Trim(strings.Join(fields[i+1:], " "), "'\"")
			}
			break
		}
		switch fields[i] {
		case "out":
			dir = model.DirOut
		case "in":
			dir = model.DirIn
		case "on":
			if i+1 < len(fields) {
				iface = fields[i+1]
				i++
			}
		case "from":
			if i+1 < len(fields) && fields[i+1] != "any" {
				if dir == model.DirIn {
					remoteAddr = fields[i+1]
				}
				i++
			}
		case "to":
			if i+1 < len(fields) && fields[i+1] != "any" {
				if dir == model.DirOut {
					remoteAddr = fields[i+1]
				}
				i++
			}
		case "port":
			if i+1 < len(fields) {
				portSpec = fields[i+1]
				i++
			}
		case "proto":
			if i+1 < len(fields) {
				proto = fields[i+1]
				i++
			}
		default:
			if portSpec == "" && (strings.Contains(fields[i], "/tcp") || strings.Contains(fields[i], "/udp") || isNumericPort(fields[i]) || (strings.Contains(fields[i], ":") && !strings.Contains(fields[i], "::") && !strings.Contains(fields[i], "."))) {
				_, portSpec, proto = splitUfwToken(fields[i])
			}
		}
	}

	if portSpec == "" && remoteAddr != "" {
		inAct, outAct := "Default", "Default"
		if dir == model.DirIn {
			inAct = string(act)
		} else {
			outAct = string(act)
		}
		return true, true, gr, model.LanIpRule{
			ID: stableID("ufw-add-lan", t), Enabled: true, Address: remoteAddr, Protocol: proto,
			InboundAction: inAct, OutboundAction: outAct, Note: tagNote("[UFW]", comment), NativeBackend: "ufw",
		}, rawArgs
	}
	gr = model.GranularRule{
		ID: stableID("ufw-add-gr", t), Name: tagNote("[UFW]", comment), Action: act, Direction: dir, Protocol: proto, RemoteAddresses: remoteAddr, InterfaceName: iface, RateLimit: rateLimit, NativeBackend: "ufw",
	}
	if dir == model.DirIn {
		gr.LocalPorts = portSpec
	} else {
		gr.RemotePorts = portSpec
	}
	return true, false, gr, lr, rawArgs
}

func ParseUfwShowAddedToRules(raw string) ([]model.AppException, []model.LanIpRule) {
	var rules []model.GranularRule
	var lans []model.LanIpRule
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		ok, isLan, gr, lr, _ := parseUfwShowAddedLine(t)
		if !ok {
			continue
		}
		if isLan {
			lans = append(lans, lr)
		} else {
			rules = append(rules, gr)
		}
	}
	var apps []model.AppException
	if len(rules) > 0 {
		apps = append(apps, model.AppException{
			ID: "ufw-imported-global", SubjectKind: model.SubjectGlobal, Target: "*", PolicyKind: model.PolicyRuleList, Rules: rules, Comment: "Imported from UFW",
		})
	}
	return apps, lans
}

type fwdServiceXML struct {
	Ports []struct {
		Protocol string `xml:"protocol,attr"`
		Port     string `xml:"port,attr"`
	} `xml:"port"`
}

func resolveFirewalldServicePorts(svcName string) [][2]string {
	dirs := []string{"/etc/firewalld/services", "/usr/lib/firewalld/services"}
	for _, d := range dirs {
		p := filepath.Join(d, svcName+".xml")
		if raw, err := os.ReadFile(p); err == nil {
			var doc fwdServiceXML
			if xml.Unmarshal(raw, &doc) == nil && len(doc.Ports) > 0 {
				var out [][2]string
				for _, pp := range doc.Ports {
					out = append(out, [2]string{pp.Port, pp.Protocol})
				}
				return out
			}
		}
	}
	builtin := map[string][][2]string{
		"ssh":        {{"22", "tcp"}},
		"http":       {{"80", "tcp"}},
		"https":      {{"443", "tcp"}},
		"cockpit":    {{"9090", "tcp"}},
		"dhcpv6-client": {{"546", "udp"}},
		"mdns":       {{"5353", "udp"}},
		"mysql":      {{"3306", "tcp"}},
		"postgresql": {{"5432", "tcp"}},
		"samba":      {{"139", "tcp"}, {"445", "tcp"}},
	}
	return builtin[strings.ToLower(svcName)]
}

var richPortRx = regexp.MustCompile(`port="([^"]+)"\s+protocol="([^"]+)"`)
var richSrcRx = regexp.MustCompile(`source\s+address="([^"]+)"`)

func ParseFirewalldListAll(raw string, svcLookup func(string) [][2]string) ([]model.AppException, []model.LanIpRule) {
	var rules []model.GranularRule
	var lans []model.LanIpRule
	inRich := false

	for _, rawLine := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(rawLine)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "rich rules:") {
			inRich = true
			continue
		}
		if !inRich && strings.HasPrefix(t, "services:") {
			for _, svc := range strings.Fields(strings.TrimPrefix(t, "services:")) {
				for _, pp := range svcLookup(svc) {
					rules = append(rules, model.GranularRule{
						ID:            stableID("fwd-svc", svc+"|"+pp[0]+"|"+pp[1]),
						Name:          "[firewalld] service: " + svc,
						Action:        model.ActionAllow,
						Direction:     model.DirIn,
						Protocol:      pp[1],
						LocalPorts:    pp[0],
						NativeBackend: "firewalld",
					})
				}
			}
			continue
		}
		if !inRich && strings.HasPrefix(t, "ports:") {
			for _, tok := range strings.Fields(strings.TrimPrefix(t, "ports:")) {
				_, port, proto := splitUfwToken(tok)
				if port != "" {
					rules = append(rules, model.GranularRule{
						ID:            stableID("fwd-port", tok),
						Name:          "[firewalld] port " + tok,
						Action:        model.ActionAllow,
						Direction:     model.DirIn,
						Protocol:      proto,
						LocalPorts:    port,
						NativeBackend: "firewalld",
					})
				}
			}
			continue
		}
		if !inRich && strings.HasPrefix(t, "sources:") {
			for _, src := range strings.Fields(strings.TrimPrefix(t, "sources:")) {
				lans = append(lans, model.LanIpRule{
					ID: stableID("fwd-src", src), Enabled: true, Address: src, Protocol: "any", InboundAction: "Allow", OutboundAction: "Default", Note: "[firewalld source]", NativeBackend: "firewalld",
				})
			}
			continue
		}
		if inRich && strings.HasPrefix(t, "rule ") {
			act := model.ActionAllow
			if strings.Contains(t, " reject") || strings.Contains(t, " drop") {
				act = model.ActionBlock
			}
			src := ""
			if sm := richSrcRx.FindStringSubmatch(t); sm != nil {
				src = sm[1]
			}
			port, proto := "", "any"
			if pm := richPortRx.FindStringSubmatch(t); pm != nil {
				port = pm[1]
				proto = pm[2]
			}
			if port == "" && src != "" {
				lans = append(lans, model.LanIpRule{
					ID: stableID("fwd-rich-lan", t), Enabled: true, Address: src, Protocol: "any", InboundAction: string(act), OutboundAction: "Default", Note: "[firewalld rich]", NativeBackend: "firewalld",
				})
			} else {
				rules = append(rules, model.GranularRule{
					ID: stableID("fwd-rich-gr", t), Name: "[firewalld rich]", Action: act, Direction: model.DirIn, Protocol: proto, RemoteAddresses: src, LocalPorts: port, NativeBackend: "firewalld",
				})
			}
		} else if strings.Contains(t, ":") {
			inRich = false
		}
	}

	var apps []model.AppException
	if len(rules) > 0 {
		apps = append(apps, model.AppException{
			ID: "firewalld-imported-global", SubjectKind: model.SubjectGlobal, Target: "*", PolicyKind: model.PolicyRuleList, Rules: rules, Comment: "Imported from firewalld (editable/deletable)",
		})
	}
	return apps, lans
}

func granularSemanticKey(gr model.GranularRule) string {
	p := strings.ToLower(strings.TrimSpace(gr.Protocol))
	if p == "" || p == "*" {
		p = "any"
	}
	lp := strings.ReplaceAll(strings.TrimSpace(gr.LocalPorts), ":", "-")
	rp := strings.ReplaceAll(strings.TrimSpace(gr.RemotePorts), ":", "-")
	return strings.ToLower(fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s",
		gr.Action, gr.Direction, p,
		strings.TrimSpace(gr.RemoteAddresses),
		lp,
		rp,
		strings.TrimSpace(gr.InterfaceName),
		strings.TrimSpace(gr.RateLimit)))
}

func lanSemanticKey(lr model.LanIpRule) string {
	p := strings.ToLower(strings.TrimSpace(lr.Protocol))
	if p == "" || p == "*" {
		p = "any"
	}
	return strings.ToLower(fmt.Sprintf("%s|%s|%s|%s|%s|%s",
		strings.TrimSpace(lr.Address), p,
		lr.InboundAction, strings.TrimSpace(lr.InboundPorts),
		lr.OutboundAction, strings.TrimSpace(lr.OutboundPorts)))
}

func DeduplicateConfigRules(cfg *model.ServerConfig) {
	seenGlobal := make(map[string]bool)
	for i := range cfg.AppExceptions {
		ex := &cfg.AppExceptions[i]
		if ex.PolicyKind != model.PolicyRuleList || len(ex.Rules) == 0 {
			continue
		}
		if ex.SubjectKind == model.SubjectGlobal {
			var kept []model.GranularRule
			for _, r := range ex.Rules {
				k := granularSemanticKey(r)
				if !seenGlobal[k] {
					seenGlobal[k] = true
					kept = append(kept, r)
				}
			}
			ex.Rules = kept
		} else {
			seenApp := make(map[string]bool)
			var kept []model.GranularRule
			for _, r := range ex.Rules {
				k := granularSemanticKey(r)
				if !seenApp[k] {
					seenApp[k] = true
					kept = append(kept, r)
				}
			}
			ex.Rules = kept
		}
	}

	seenLan := make(map[string]bool)
	var keptLan []model.LanIpRule
	for _, lr := range cfg.LanRules {
		k := lanSemanticKey(lr)
		if !seenLan[k] {
			seenLan[k] = true
			keptLan = append(keptLan, lr)
		}
	}
	cfg.LanRules = keptLan
}

func mergeAppExceptions(cfg *model.ServerConfig, incoming []model.AppException) int {
	added := 0
	seenGlobal := make(map[string]bool)
	for _, ex := range cfg.AppExceptions {
		if ex.SubjectKind == model.SubjectGlobal && ex.PolicyKind == model.PolicyRuleList {
			for _, r := range ex.Rules {
				seenGlobal[granularSemanticKey(r)] = true
			}
		}
	}

	for _, ex := range incoming {
		idx := -1
		for i := range cfg.AppExceptions {
			if cfg.AppExceptions[i].ID == ex.ID {
				idx = i
				break
			}
		}
		var deduped []model.GranularRule
		for _, r := range ex.Rules {
			k := granularSemanticKey(r)
			if ex.SubjectKind == model.SubjectGlobal {
				if seenGlobal[k] {
					continue
				}
				seenGlobal[k] = true
			}
			deduped = append(deduped, r)
		}
		if len(deduped) == 0 {
			continue
		}
		if idx < 0 {
			ex.Rules = deduped
			cfg.AppExceptions = append(cfg.AppExceptions, ex)
			added += len(deduped)
			continue
		}
		cfg.AppExceptions[idx].Rules = append(cfg.AppExceptions[idx].Rules, deduped...)
		added += len(deduped)
	}
	return added
}

func mergeLanRules(cfg *model.ServerConfig, incoming []model.LanIpRule) int {
	seen := make(map[string]bool)
	for _, lr := range cfg.LanRules {
		seen[lr.ID] = true
		seen[lanSemanticKey(lr)] = true
	}
	added := 0
	for _, lr := range incoming {
		k := lanSemanticKey(lr)
		if !seen[lr.ID] && !seen[k] {
			cfg.LanRules = append(cfg.LanRules, lr)
			seen[lr.ID] = true
			seen[k] = true
			added++
		}
	}
	return added
}

func extractIface(tok, cur string) (string, string) {
	idx := strings.Index(strings.ToLower(tok), " on ")
	if idx < 0 {
		return tok, cur
	}
	rest := strings.TrimSpace(tok[idx+4:])
	fields := strings.Fields(rest)
	if len(fields) > 0 && cur == "" {
		cur = fields[0]
	}
	return strings.TrimSpace(tok[:idx]), cur
}

func splitUfwToken(tok string) (addr, port, proto string) {
	proto = "any"
	t := strings.TrimSpace(tok)
	if t == "" || strings.EqualFold(t, "Anywhere") || strings.EqualFold(t, "any") {
		return t, "", "any"
	}
	parts := strings.Fields(t)
	if len(parts) == 2 {
		addr = parts[0]
		port, proto = splitPortProto(parts[1])
		return
	}
	if strings.Contains(t, "/tcp") || strings.Contains(t, "/udp") || isNumericPort(t) || (strings.Contains(t, ":") && !strings.Contains(t, ".") && !strings.Contains(t, "::")) {
		port, proto = splitPortProto(t)
		return "", port, proto
	}
	return t, "", "any"
}

func splitPortProto(s string) (string, string) {
	if i := strings.IndexByte(s, '/'); i > 0 {
		return strings.TrimSpace(s[:i]), strings.ToLower(strings.TrimSpace(s[i+1:]))
	}
	return strings.TrimSpace(s), "any"
}

func isNumericPort(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func tagNote(prefix, comment string) string {
	if comment == "" {
		return prefix
	}
	return prefix + " " + comment
}

func stableID(prefix, key string) string {
	h := sha1.Sum([]byte(key))
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(h[:6]))
}
