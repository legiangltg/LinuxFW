package compat

import (
	"fmt"
	"os/exec"
	"strings"

	"linuxfw/internal/model"
)

type CmdRunner func(name string, args ...string) ([]byte, error)

func defaultRunner(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

type BackendAvailability struct {
	HasUfw          bool
	HasFirewalld    bool
	FirewalldActive bool
}

func probeAvailability(run CmdRunner) BackendAvailability {
	var av BackendAvailability
	if _, err := exec.LookPath("ufw"); err == nil {
		av.HasUfw = true
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		av.HasFirewalld = true
		if _, err := run("firewall-cmd", "--state"); err == nil {
			av.FirewalldActive = true
		}
	} else if _, err := exec.LookPath("firewall-offline-cmd"); err == nil {
		av.HasFirewalld = true
	}
	return av
}

func InferGranularNativeBackend(ex model.AppException, gr model.GranularRule) string {
	if ex.SubjectKind != model.SubjectGlobal || ex.PolicyKind != model.PolicyRuleList {
		return ""
	}
	if b := strings.ToLower(strings.TrimSpace(gr.NativeBackend)); b != "" {
		return b
	}
	hint := strings.ToLower(gr.Name + " " + ex.Comment + " " + ex.ID)
	hasUfw := strings.Contains(hint, "[ufw]") || ex.ID == "ufw-imported-global"
	hasFwd := strings.Contains(hint, "[firewalld") || ex.ID == "firewalld-imported-global"
	switch {
	case hasUfw && hasFwd:
		return "ufw+firewalld"
	case hasUfw:
		return "ufw"
	case hasFwd:
		return "firewalld"
	default:
		return ""
	}
}

func InferLanNativeBackend(lr model.LanIpRule) string {
	if b := strings.ToLower(strings.TrimSpace(lr.NativeBackend)); b != "" {
		return b
	}
	hint := strings.ToLower(lr.Note)
	hasUfw := strings.Contains(hint, "[ufw")
	hasFwd := strings.Contains(hint, "[firewalld")
	switch {
	case hasUfw && hasFwd:
		return "ufw+firewalld"
	case hasUfw:
		return "ufw"
	case hasFwd:
		return "firewalld"
	default:
		return ""
	}
}

func hasBackend(backendSpec, name string) bool {
	if backendSpec == "" {
		return false
	}
	for _, part := range strings.FieldsFunc(strings.ToLower(backendSpec), func(r rune) bool { return r == '+' || r == ',' || r == ' ' }) {
		if part == name {
			return true
		}
	}
	return false
}

// SyncNativeChanges diffs prevCfg -> newCfg and propagates Created, Edited, Deleted, and Enabled/Disabled
// Global GranularRules and LanIpRules directly to UFW and firewalld so native rules stay synchronized.
func SyncNativeChanges(prevCfg, newCfg model.ServerConfig) error {
	return SyncNativeChangesWithRunner(prevCfg, newCfg, defaultRunner, probeAvailability(defaultRunner))
}

func SyncNativeChangesWithRunner(prevCfg, newCfg model.ServerConfig, run CmdRunner, av BackendAvailability) error {
	var errs []string
	fwdChanged := false

	for _, backend := range []string{"ufw", "firewalld"} {
		if backend == "ufw" && !av.HasUfw {
			continue
		}
		if backend == "firewalld" && !av.HasFirewalld {
			continue
		}

		// 1. Diff active GranularRules belonging to this backend
		oldGr := collectGranularForBackend(prevCfg, backend)
		newGr := collectGranularForBackend(newCfg, backend)

		for _, oldItem := range oldGr {
			if matchesGranularSet(oldItem, newGr) {
				continue
			}
			var err error
			if backend == "ufw" {
				err = deleteGranularFromUfw(oldItem, run)
			} else {
				var ch bool
				ch, err = deleteGranularFromFirewalld(oldItem, run, av.FirewalldActive)
				if ch {
					fwdChanged = true
				}
			}
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s del port rule: %v", backend, err))
			}
		}

		for _, newItem := range newGr {
			if matchesGranularSet(newItem, oldGr) {
				continue
			}
			var err error
			if backend == "ufw" {
				err = addGranularToUfw(newItem, run)
			} else {
				err = addGranularToFirewalld(newItem, run, av.FirewalldActive)
				fwdChanged = true
			}
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s add port rule: %v", backend, err))
			}
		}

		// 2. Diff active LanIpRules belonging to this backend
		oldLan := collectLanForBackend(prevCfg, backend)
		newLan := collectLanForBackend(newCfg, backend)

		for _, oldLr := range oldLan {
			if matchesLanSet(oldLr, newLan) {
				continue
			}
			var err error
			if backend == "ufw" {
				err = deleteLanFromUfw(oldLr, run)
			} else {
				var ch bool
				ch, err = deleteLanFromFirewalld(oldLr, run, av.FirewalldActive)
				if ch {
					fwdChanged = true
				}
			}
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s del ip rule: %v", backend, err))
			}
		}

		for _, newLr := range newLan {
			if matchesLanSet(newLr, oldLan) {
				continue
			}
			var err error
			if backend == "ufw" {
				err = addLanToUfw(newLr, run)
			} else {
				err = addLanToFirewalld(newLr, run, av.FirewalldActive)
				fwdChanged = true
			}
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s add ip rule: %v", backend, err))
			}
		}
	}

	if fwdChanged && av.FirewalldActive {
		if out, err := run("firewall-cmd", "--reload"); err != nil {
			errs = append(errs, fmt.Sprintf("firewall-cmd --reload: %v (%s)", err, strings.TrimSpace(string(out))))
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func collectGranularForBackend(cfg model.ServerConfig, backend string) []model.GranularRule {
	var out []model.GranularRule
	for _, ex := range cfg.AppExceptions {
		if ex.Disabled || ex.SubjectKind != model.SubjectGlobal || ex.PolicyKind != model.PolicyRuleList {
			continue
		}
		for _, gr := range ex.Rules {
			if gr.Disabled {
				continue
			}
			if hasBackend(InferGranularNativeBackend(ex, gr), backend) {
				out = append(out, gr)
			}
		}
	}
	return out
}

func collectLanForBackend(cfg model.ServerConfig, backend string) []model.LanIpRule {
	var out []model.LanIpRule
	for _, lr := range cfg.LanRules {
		if !lr.Enabled {
			continue
		}
		if hasBackend(InferLanNativeBackend(lr), backend) {
			out = append(out, lr)
		}
	}
	return out
}

func matchesGranularSet(target model.GranularRule, list []model.GranularRule) bool {
	k := granularSemanticKey(target)
	for _, it := range list {
		if granularSemanticKey(it) == k {
			return true
		}
	}
	return false
}

func matchesLanSet(target model.LanIpRule, list []model.LanIpRule) bool {
	k := lanSemanticKey(target)
	for _, it := range list {
		if lanSemanticKey(it) == k {
			return true
		}
	}
	return false
}

// --- UFW Operations ---

func expandNativeAddresses(addrSpec string) []string {
	t := strings.TrimSpace(addrSpec)
	if t == "" || t == "*" || strings.EqualFold(t, "any") || strings.EqualFold(t, "Anywhere") {
		return []string{"any"}
	}
	var out []string
	for _, tok := range strings.Split(t, ",") {
		p := strings.TrimSpace(tok)
		if p == "" {
			continue
		}
		if strings.EqualFold(p, "LocalSubnet") || strings.EqualFold(p, "LAN") {
			out = append(out, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
		} else {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{"any"}
	}
	return out
}

func expandUfwDirections(dir model.Direction) []model.Direction {
	if dir == model.DirInOut {
		return []model.Direction{model.DirIn, model.DirOut}
	}
	if dir == model.DirOut {
		return []model.Direction{model.DirOut}
	}
	return []model.Direction{model.DirIn}
}

func expandProtos(proto, portSpec string) []string {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "tcp" || p == "udp" {
		return []string{p}
	}
	if p == "tcpudp" || (portSpec != "" && (p == "" || p == "*" || p == "any")) {
		return []string{"tcp", "udp"}
	}
	return []string{"any"}
}

func buildUfwArgsForTuple(act model.RuleAction, rateLimit string, dir model.Direction, iface, remoteAddr, portSpec, proto string) []string {
	actWord := "allow"
	if act == model.ActionBlock {
		actWord = "deny"
	} else if strings.TrimSpace(rateLimit) != "" {
		actWord = "limit"
	}
	args := []string{actWord}
	if dir == model.DirOut {
		args = append(args, "out")
	} else {
		args = append(args, "in")
	}
	if iface = strings.TrimSpace(iface); iface != "" {
		args = append(args, "on", iface)
	}
	if dir == model.DirIn {
		if remoteAddr != "" && remoteAddr != "any" {
			args = append(args, "from", remoteAddr, "to", "any")
		} else if portSpec != "" || iface != "" {
			args = append(args, "from", "any", "to", "any")
		}
	} else {
		if remoteAddr != "" && remoteAddr != "any" {
			args = append(args, "to", remoteAddr)
		} else {
			args = append(args, "to", "any")
		}
	}
	ufwPort := strings.ReplaceAll(strings.TrimSpace(portSpec), "-", ":")
	if ufwPort != "" && ufwPort != "*" {
		args = append(args, "port", ufwPort)
	}
	if proto == "tcp" || proto == "udp" {
		args = append(args, "proto", proto)
	}
	return args
}

func addGranularToUfw(gr model.GranularRule, run CmdRunner) error {
	addrs := expandNativeAddresses(gr.RemoteAddresses)
	dirs := expandUfwDirections(gr.Direction)
	for _, d := range dirs {
		ps := gr.LocalPorts
		if d == model.DirOut {
			if strings.TrimSpace(gr.RemotePorts) != "" {
				ps = gr.RemotePorts
			}
		} else if strings.TrimSpace(ps) == "" {
			ps = gr.RemotePorts
		}
		ps = strings.TrimSpace(ps)
		if ps == "*" {
			ps = ""
		}
		for _, a := range addrs {
			for _, pr := range expandProtos(gr.Protocol, ps) {
				args := buildUfwArgsForTuple(gr.Action, gr.RateLimit, d, gr.InterfaceName, a, ps, pr)
				if out, err := run("ufw", args...); err != nil {
					return fmt.Errorf("ufw %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
				}
			}
		}
	}
	return nil
}

func deleteGranularFromUfw(gr model.GranularRule, run CmdRunner) error {
	out, _ := run("sh", "-c", "LC_ALL=C ufw show added 2>/dev/null || true")
	matched := 0
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		ok, isLan, parsedGr, _, rawArgs := parseUfwShowAddedLine(t)
		if !ok || isLan {
			continue
		}
		if ufwGranularMatches(gr, parsedGr) {
			matched++
			_, _ = run("sh", "-c", fmt.Sprintf("LC_ALL=C ufw --force delete %s", rawArgs))
		}
	}
	if matched > 0 {
		return nil
	}
	// Fallback direct delete syntax if not matched via ufw show added
	addrs := expandNativeAddresses(gr.RemoteAddresses)
	for _, d := range expandUfwDirections(gr.Direction) {
		ps := gr.LocalPorts
		if d == model.DirOut && strings.TrimSpace(gr.RemotePorts) != "" {
			ps = gr.RemotePorts
		}
		if ps == "*" {
			ps = ""
		}
		for _, a := range addrs {
			for _, pr := range expandProtos(gr.Protocol, ps) {
				args := append([]string{"--force", "delete"}, buildUfwArgsForTuple(gr.Action, gr.RateLimit, d, gr.InterfaceName, a, ps, pr)...)
				_, _ = run("ufw", args...)
			}
		}
	}
	return nil
}

func ufwGranularMatches(target, candidate model.GranularRule) bool {
	if target.Action != candidate.Action {
		return false
	}
	if target.Direction != model.DirInOut && target.Direction != candidate.Direction {
		return false
	}
	tp := strings.ToLower(strings.TrimSpace(target.Protocol))
	cp := strings.ToLower(strings.TrimSpace(candidate.Protocol))
	if tp == "" || tp == "*" {
		tp = "any"
	}
	if cp == "" || cp == "*" {
		cp = "any"
	}
	if tp != "any" && cp != "any" && tp != cp {
		if tp != "tcpudp" || (cp != "tcp" && cp != "udp") {
			return false
		}
	}
	tAddr := strings.TrimSpace(target.RemoteAddresses)
	cAddr := strings.TrimSpace(candidate.RemoteAddresses)
	if !strings.EqualFold(tAddr, cAddr) {
		// Check expanded LAN addresses
		exp := expandNativeAddresses(tAddr)
		found := false
		for _, e := range exp {
			if strings.EqualFold(e, cAddr) || (e == "any" && cAddr == "") {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if !strings.EqualFold(strings.TrimSpace(target.InterfaceName), strings.TrimSpace(candidate.InterfaceName)) {
		return false
	}
	norm := func(s string) string { return strings.ReplaceAll(strings.TrimSpace(s), ":", "-") }
	tPort := norm(target.LocalPorts)
	if candidate.Direction == model.DirOut && norm(target.RemotePorts) != "" {
		tPort = norm(target.RemotePorts)
	}
	cPort := norm(candidate.LocalPorts)
	if candidate.Direction == model.DirOut && norm(candidate.RemotePorts) != "" {
		cPort = norm(candidate.RemotePorts)
	}
	return strings.EqualFold(tPort, cPort)
}

func lanToUfwGranulars(lr model.LanIpRule) []model.GranularRule {
	var out []model.GranularRule
	if strings.EqualFold(lr.InboundAction, "Allow") || strings.EqualFold(lr.InboundAction, "Block") {
		act := model.ActionAllow
		if strings.EqualFold(lr.InboundAction, "Block") {
			act = model.ActionBlock
		}
		out = append(out, model.GranularRule{
			Action:          act,
			Direction:       model.DirIn,
			Protocol:        lr.Protocol,
			RemoteAddresses: lr.Address,
			LocalPorts:      lr.InboundPorts,
		})
	}
	if strings.EqualFold(lr.OutboundAction, "Allow") || strings.EqualFold(lr.OutboundAction, "Block") {
		act := model.ActionAllow
		if strings.EqualFold(lr.OutboundAction, "Block") {
			act = model.ActionBlock
		}
		out = append(out, model.GranularRule{
			Action:          act,
			Direction:       model.DirOut,
			Protocol:        lr.Protocol,
			RemoteAddresses: lr.Address,
			RemotePorts:     lr.OutboundPorts,
		})
	}
	return out
}

func addLanToUfw(lr model.LanIpRule, run CmdRunner) error {
	for _, gr := range lanToUfwGranulars(lr) {
		if err := addGranularToUfw(gr, run); err != nil {
			return err
		}
	}
	return nil
}

func deleteLanFromUfw(lr model.LanIpRule, run CmdRunner) error {
	out, _ := run("sh", "-c", "LC_ALL=C ufw show added 2>/dev/null || true")
	kTarget := lanSemanticKey(lr)
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(line)
		ok, isLan, parsedGr, parsedLr, rawArgs := parseUfwShowAddedLine(t)
		if !ok {
			continue
		}
		if isLan && lanSemanticKey(parsedLr) == kTarget {
			_, _ = run("sh", "-c", fmt.Sprintf("LC_ALL=C ufw --force delete %s", rawArgs))
			continue
		}
		if !isLan {
			for _, g := range lanToUfwGranulars(lr) {
				if ufwGranularMatches(g, parsedGr) {
					_, _ = run("sh", "-c", fmt.Sprintf("LC_ALL=C ufw --force delete %s", rawArgs))
					break
				}
			}
		}
	}
	return nil
}

// --- firewalld Operations ---

func runFirewalldMutation(run CmdRunner, active bool, flag string) error {
	var bin string
	var args []string
	if active {
		bin = "firewall-cmd"
		args = []string{"--permanent", flag}
	} else {
		bin = "firewall-offline-cmd"
		args = []string{flag}
	}
	if out, err := run(bin, args...); err != nil {
		return fmt.Errorf("%s %s: %v (%s)", bin, flag, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func listFirewalldAll(run CmdRunner, active bool) string {
	if active {
		if out, err := run("firewall-cmd", "--list-all"); err == nil {
			return string(out)
		}
	}
	out, _ := run("firewall-offline-cmd", "--list-all")
	return string(out)
}

func addGranularToFirewalld(gr model.GranularRule, run CmdRunner, active bool) error {
	ports := strings.TrimSpace(gr.LocalPorts)
	if ports == "" || ports == "*" {
		ports = strings.TrimSpace(gr.RemotePorts)
	}
	if ports == "*" {
		ports = ""
	}
	ports = strings.ReplaceAll(ports, ":", "-")
	addrs := expandNativeAddresses(gr.RemoteAddresses)

	canSimplePort := gr.Action == model.ActionAllow &&
		gr.Direction != model.DirOut &&
		len(addrs) == 1 && addrs[0] == "any" &&
		ports != ""

	if canSimplePort {
		protos := expandProtos(gr.Protocol, ports)
		if strings.ToLower(strings.TrimSpace(gr.Protocol)) != "any" && strings.ToLower(strings.TrimSpace(gr.Protocol)) != "" {
			for _, tok := range strings.Split(ports, ",") {
				pt := strings.TrimSpace(tok)
				if pt == "" {
					continue
				}
				for _, pr := range protos {
					if err := runFirewalldMutation(run, active, fmt.Sprintf("--add-port=%s/%s", pt, pr)); err != nil {
						return err
					}
				}
			}
			return nil
		}
	}

	actWord := "accept"
	if gr.Action == model.ActionBlock {
		actWord = "drop"
	}
	portTokens := []string{""}
	if ports != "" {
		portTokens = strings.Split(ports, ",")
	}
	for _, a := range addrs {
		fam := "ipv4"
		if strings.Contains(a, ":") {
			fam = "ipv6"
		}
		for _, ptRaw := range portTokens {
			pt := strings.TrimSpace(ptRaw)
			protos := []string{""}
			if pt != "" {
				protos = expandProtos(gr.Protocol, pt)
			}
			for _, pr := range protos {
				var parts []string
				parts = append(parts, fmt.Sprintf(`rule family="%s"`, fam))
				if a != "any" {
					parts = append(parts, fmt.Sprintf(`source address="%s"`, a))
				}
				if pt != "" && (pr == "tcp" || pr == "udp") {
					parts = append(parts, fmt.Sprintf(`port port="%s" protocol="%s"`, pt, pr))
				}
				parts = append(parts, actWord)
				if err := runFirewalldMutation(run, active, "--add-rich-rule="+strings.Join(parts, " ")); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func deleteGranularFromFirewalld(gr model.GranularRule, run CmdRunner, active bool) (bool, error) {
	raw := listFirewalldAll(run, active)
	if raw == "" {
		return false, nil
	}
	changed := false
	// Check if this came from a firewalld service
	if strings.HasPrefix(strings.ToLower(gr.Name), "[firewalld] service:") {
		svc := strings.TrimSpace(gr.Name[len("[firewalld] service:"):])
		if svc != "" {
			if err := runFirewalldMutation(run, active, "--remove-service="+svc); err == nil {
				changed = true
			}
		}
	}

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
		if !inRich && strings.HasPrefix(t, "ports:") {
			for _, tok := range strings.Fields(strings.TrimPrefix(t, "ports:")) {
				_, p, pr := splitUfwToken(tok)
				cand := model.GranularRule{Action: model.ActionAllow, Direction: model.DirIn, Protocol: pr, LocalPorts: p}
				if ufwGranularMatches(gr, cand) {
					if err := runFirewalldMutation(run, active, "--remove-port="+tok); err == nil {
						changed = true
					}
				}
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
			cand := model.GranularRule{Action: act, Direction: model.DirIn, Protocol: proto, RemoteAddresses: src, LocalPorts: port}
			if ufwGranularMatches(gr, cand) {
				if err := runFirewalldMutation(run, active, "--remove-rich-rule="+t); err == nil {
					changed = true
				}
			}
		} else if strings.Contains(t, ":") {
			inRich = false
		}
	}
	return changed, nil
}

func addLanToFirewalld(lr model.LanIpRule, run CmdRunner, active bool) error {
	for _, a := range expandNativeAddresses(lr.Address) {
		if a == "any" {
			continue
		}
		inPorts := strings.TrimSpace(lr.InboundPorts)
		if strings.EqualFold(lr.InboundAction, "Allow") && inPorts == "" && (lr.Protocol == "" || strings.EqualFold(lr.Protocol, "any")) {
			if err := runFirewalldMutation(run, active, "--add-source="+a); err != nil {
				return err
			}
			continue
		}
		if strings.EqualFold(lr.InboundAction, "Allow") || strings.EqualFold(lr.InboundAction, "Block") {
			act := model.ActionAllow
			if strings.EqualFold(lr.InboundAction, "Block") {
				act = model.ActionBlock
			}
			if err := addGranularToFirewalld(model.GranularRule{
				Action: act, Direction: model.DirIn, Protocol: lr.Protocol, RemoteAddresses: a, LocalPorts: inPorts,
			}, run, active); err != nil {
				return err
			}
		}
	}
	return nil
}

func deleteLanFromFirewalld(lr model.LanIpRule, run CmdRunner, active bool) (bool, error) {
	raw := listFirewalldAll(run, active)
	if raw == "" {
		return false, nil
	}
	changed := false
	inRich := false
	addrs := expandNativeAddresses(lr.Address)
	hasAddr := func(s string) bool {
		for _, a := range addrs {
			if strings.EqualFold(a, s) {
				return true
			}
		}
		return false
	}

	for _, rawLine := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(rawLine)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "rich rules:") {
			inRich = true
			continue
		}
		if !inRich && strings.HasPrefix(t, "sources:") {
			for _, src := range strings.Fields(strings.TrimPrefix(t, "sources:")) {
				if hasAddr(src) && strings.EqualFold(lr.InboundAction, "Allow") {
					if err := runFirewalldMutation(run, active, "--remove-source="+src); err == nil {
						changed = true
					}
				}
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
			port := ""
			if pm := richPortRx.FindStringSubmatch(t); pm != nil {
				port = pm[1]
			}
			if port == "" && src != "" && hasAddr(src) {
				expected := "Allow"
				if act == model.ActionBlock {
					expected = "Block"
				}
				if strings.EqualFold(lr.InboundAction, expected) {
					if err := runFirewalldMutation(run, active, "--remove-rich-rule="+t); err == nil {
						changed = true
					}
				}
			}
		} else if strings.Contains(t, ":") {
			inRich = false
		}
	}
	return changed, nil
}
