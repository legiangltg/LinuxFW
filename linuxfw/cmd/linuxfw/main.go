package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"linuxfw/internal/compat"
	"linuxfw/internal/model"
	"linuxfw/internal/nfq"
	"linuxfw/internal/nft"
	"linuxfw/internal/notify"
	"linuxfw/internal/proc"
	"linuxfw/internal/rules"
)

const (
	DaemonVersion   = "1.0.0"
	QueueNum uint16 = 100
)

func main() {
	if len(os.Args) < 2 {
		printHelp()
		return
	}

	cfgPath := envOr("LINUXFW_CONFIG", rules.DefaultConfigPath)
	logPath := envOr("LINUXFW_LOG", rules.DefaultLogPath)
	sockPath := envOr("LINUXFW_SOCK", rules.DefaultSocketPath)

	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Println("linuxfw " + DaemonVersion)
	case "daemon":
		if err := runDaemon(cfgPath, logPath, sockPath); err != nil {
			fmt.Fprintf(os.Stderr, "linuxfw daemon error: %v\n", err)
			os.Exit(1)
		}
	case "status":
		cfg, err := rules.LoadConfig(cfgPath, 22)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load config error: %v\n", err)
			os.Exit(1)
		}
		pretty, distro, selinux, kern := proc.DetectOSMeta()
		nativeSt := compat.LoadState(compat.DefaultStatePath)
		hasUfw, ufwAct, hasFwd, fwdAct, fwdEn := compat.DetectBackends()
		nativeSt.UfwInstalled = hasUfw
		nativeSt.FirewalldInstalled = hasFwd
		if nativeSt.ActiveBackendLabel == "" {
			nativeSt.UfwWasActive = ufwAct
			nativeSt.FirewalldWasActive = fwdAct
			nativeSt.FirewalldWasEnabled = fwdEn
		}
		snap := model.HostStatusSnapshot{
			DaemonVersion:      DaemonVersion,
			OSPrettyName:       pretty,
			DistroID:           distro,
			SELinuxMode:        selinux,
			KernelVersion:      kern,
			Mode:               cfg.Mode,
			NfQueueActive:      isSocketReachable(sockPath),
			NativeFirewall:     compat.BackendSummary(nativeSt),
			NativeTakenOver:    nativeSt.TakenOver,
			UfwInstalled:       hasUfw,
			FirewalldInstalled: hasFwd,
			AppExceptionsCount: len(cfg.AppExceptions),
			LanRulesCount:      len(cfg.LanRules),
			SchedulesCount:     len(cfg.Schedules),
			Config:             cfg,
		}
		enc, _ := json.MarshalIndent(snap, "", "  ")
		fmt.Println(string(enc))
	case "set-mode":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: linuxfw set-mode <Normal|AllowOutgoing|BlockAll|LanOnly|Learning|Disabled>")
			os.Exit(1)
		}
		cfg, err := rules.LoadConfig(cfgPath, 22)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		cfg.Mode = model.FirewallMode(os.Args[2])
		if err := applyAndNotify(cfgPath, sockPath, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		fmt.Println("OK")
	case "set-config":
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "stdin read error: %v\n", err)
			os.Exit(1)
		}
		var cfg model.ServerConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			fmt.Fprintf(os.Stderr, "invalid config json: %v\n", err)
			os.Exit(1)
		}
		prevCfg, prevErr := rules.LoadConfig(cfgPath, 22)
		hasPrev := prevErr == nil
		if _, statErr := os.Stat(cfgPath); os.IsNotExist(statErr) {
			hasPrev = false
		}
		if err := applyAndNotify(cfgPath, sockPath, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		if hasPrev {
			if err := compat.SyncNativeChanges(prevCfg, cfg); err != nil {
				fmt.Fprintf(os.Stderr, "native sync warning: %v\n", err)
			}
		}
		fmt.Println("OK")
	case "logs":
		n := 200
		if len(os.Args) >= 3 {
			if parsed, err := strconv.Atoi(os.Args[2]); err == nil && parsed > 0 {
				n = parsed
			}
		}
		lines := tailFileLines(logPath, n)
		for _, ln := range lines {
			fmt.Println(ln)
		}
	case "reload":
		_ = notifyDaemon(sockPath, "RELOAD")
		fmt.Println("OK")
	case "import-native":
		cfg, err := rules.LoadConfig(cfgPath, 22)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		appsAdded, lanAdded := compat.ImportAllNativeRules(&cfg)
		if err := applyAndNotify(cfgPath, sockPath, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		fmt.Printf("{\"addedApps\":%d,\"addedLan\":%d}\n", appsAdded, lanAdded)
	case "restore-native":
		_ = nft.Remove()
		st := compat.RestoreNative(compat.DefaultStatePath)
		enc, _ := json.Marshal(st)
		fmt.Println(string(enc))
	case "eval":
		cfg, err := rules.LoadConfig(cfgPath, 22)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		var raw []byte
		if len(os.Args) >= 3 {
			raw = []byte(os.Args[2])
		} else {
			raw, _ = io.ReadAll(os.Stdin)
		}
		var ctx model.PacketContext
		if err := json.Unmarshal(raw, &ctx); err != nil {
			fmt.Fprintf(os.Stderr, "invalid packet context json: %v\n", err)
			os.Exit(1)
		}
		res := rules.Evaluate(cfg, ctx, time.Now().UTC())
		enc, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(enc))
	case "inspect-nft":
		fmt.Print(runInspectReport())
	case "backups":
		sub := "list"
		if len(os.Args) >= 3 {
			sub = os.Args[2]
		}
		switch sub {
		case "list":
			list := rules.ListBackups(cfgPath)
			if list == nil {
				list = []model.ConfigSnapshotInfo{}
			}
			enc, _ := json.MarshalIndent(list, "", "  ")
			fmt.Println(string(enc))
		case "restore":
			if len(os.Args) < 4 {
				fmt.Fprintln(os.Stderr, "usage: linuxfw backups restore <snapshot.json>")
				os.Exit(1)
			}
			restored, err := rules.RestoreBackup(cfgPath, os.Args[3])
			if err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			if err := applyAndNotify(cfgPath, sockPath, restored); err != nil {
				fmt.Fprintf(os.Stderr, "%v\n", err)
				os.Exit(1)
			}
			fmt.Println("OK")
		default:
			fmt.Fprintln(os.Stderr, "usage: linuxfw backups <list|restore <file>>")
			os.Exit(1)
		}
	case "test-webhook":
		targetUrl := ""
		if len(os.Args) >= 3 {
			targetUrl = os.Args[2]
		} else {
			cfg, err := rules.LoadConfig(cfgPath, 22)
			if err == nil {
				targetUrl = cfg.Webhook.Url
			}
		}
		if err := notify.SendTest(targetUrl); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		fmt.Println("OK")
	default:
		printHelp()
		os.Exit(1)
	}
}

func runDaemon(cfgPath, logPath, sockPath string) error {
	var cfgMu sync.RWMutex
	cfg, err := rules.LoadConfig(cfgPath, 22)
	if err != nil {
		return err
	}
	// Ensure config exists on disk
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		_ = rules.SaveConfigAtomic(cfgPath, cfg)
	}

	if err := os.MkdirAll(filepath.Dir(logPath), 0750); err != nil {
		return err
	}

	if err := nft.Apply(cfg, QueueNum); err != nil {
		return err
	}
	eng, err := nfq.Open(QueueNum)
	if err != nil {
		_ = nft.Remove()
		return err
	}
	if cfg.Mode != model.ModeDisabled {
		prevCnt := len(cfg.AppExceptions) + len(cfg.LanRules)
		compat.TakeOver(compat.DefaultStatePath, &cfg, false)
		if len(cfg.AppExceptions)+len(cfg.LanRules) != prevCnt {
			_ = rules.SaveConfigAtomic(cfgPath, cfg)
		}
	}
	defer func() {
		eng.Close()
		// Keep nft protection intact across daemon restart/reload cycles;
		// restore native firewall only when explicitly switched to Disabled.
		cfgMu.RLock()
		isDisabled := cfg.Mode == model.ModeDisabled
		cfgMu.RUnlock()
		if isDisabled {
			_ = nft.Remove()
			compat.RestoreNative(compat.DefaultStatePath)
		}
	}()

	resolver := proc.NewResolver()
	rateLimiter := rules.NewRateLimiter()
	stopCh := make(chan struct{})
	var applyMu sync.Mutex
	learnSaveCh := make(chan struct{}, 1)

	applyLatestConfig := func() error {
		applyMu.Lock()
		defer applyMu.Unlock()
		cfgMu.RLock()
		snap := cfg
		cfgMu.RUnlock()
		if err := rules.SaveConfigAtomic(cfgPath, snap); err != nil {
			return err
		}
		return nft.Apply(snap, QueueNum)
	}

	go func() {
		for {
			select {
			case <-stopCh:
				return
			case <-learnSaveCh:
				applyMu.Lock()
				cfgMu.RLock()
				snap := cfg
				cfgMu.RUnlock()
				_ = rules.SaveConfigAtomic(cfgPath, snap)
				applyMu.Unlock()
			}
		}
	}()

	// IPC listener over Unix domain socket
	_ = os.Remove(sockPath)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0755); err == nil {
		if ln, err := net.Listen("unix", sockPath); err == nil {
			_ = os.Chmod(sockPath, 0600)
			go func() {
				defer ln.Close()
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						sc := bufio.NewScanner(c)
						if sc.Scan() && strings.TrimSpace(sc.Text()) == "RELOAD" {
							applyMu.Lock()
							cfgMu.RLock()
							sshPort := cfg.ProtectedSshPort
							cfgMu.RUnlock()
							if fresh, err := rules.LoadConfig(cfgPath, sshPort); err == nil {
								syncErr := syncModeHandover(cfgPath, &fresh)
								cfgMu.Lock()
								cfg = fresh
								cfgMu.Unlock()
								applyMu.Unlock()
								if syncErr != nil {
									_, _ = c.Write([]byte("ERR: " + syncErr.Error() + "\n"))
								} else {
									_, _ = c.Write([]byte("OK\n"))
								}
							} else {
								applyMu.Unlock()
								_, _ = c.Write([]byte("ERR: " + err.Error() + "\n"))
							}
						}
					}(conn)
				}
			}()
		}
	}

	var logMu sync.Mutex
	seenLearned := make(map[string]bool)
	notifier := notify.NewNotifier()

	var banMu sync.Mutex
	hitWindow := make(map[string][]time.Time)

	appendLog := func(entry model.BlockLogEntry) {
		b, err := json.Marshal(entry)
		if err != nil {
			return
		}
		logMu.Lock()
		defer logMu.Unlock()
		if fi, statErr := os.Stat(logPath); statErr == nil && fi.Size() > 10*1024*1024 {
			_ = os.Rename(logPath, logPath+".1")
		}
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640); err == nil {
			_, _ = f.Write(b)
			_, _ = f.Write([]byte("\n"))
			_ = f.Close()
		}
	}

	// Periodic cleaner for expired Auto-Ban / temporary AppException rules
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				now := time.Now().UTC()
				cfgMu.Lock()
				var keptLan []model.LanIpRule
				var keptApps []model.AppException
				removed := false
				for _, lr := range cfg.LanRules {
					if lr.ExpiresAtUtc != nil && now.After(*lr.ExpiresAtUtc) {
						removed = true
						continue
					}
					keptLan = append(keptLan, lr)
				}
				for _, ex := range cfg.AppExceptions {
					if ex.ExpiresAtUtc != nil && now.After(*ex.ExpiresAtUtc) {
						removed = true
						continue
					}
					keptApps = append(keptApps, ex)
				}
				if removed {
					cfg.LanRules = keptLan
					cfg.AppExceptions = keptApps
				}
				dockerChanged := refreshDockerRuleIps(&cfg)
				if removed || dockerChanged {
					cfgMu.Unlock()
					_ = applyLatestConfig()
				} else {
					cfgMu.Unlock()
				}
			}
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sigCh {
			if s == syscall.SIGHUP {
				applyMu.Lock()
				cfgMu.RLock()
				sshPort := cfg.ProtectedSshPort
				cfgMu.RUnlock()
				if fresh, err := rules.LoadConfig(cfgPath, sshPort); err == nil {
					_ = syncModeHandover(cfgPath, &fresh)
					cfgMu.Lock()
					cfg = fresh
					cfgMu.Unlock()
				}
				applyMu.Unlock()
				continue
			}
			close(stopCh)
			eng.Close()
			return
		}
	}()

	return eng.Run(stopCh, func(evt nfq.PacketEvent) bool {
		if evt.IsBridgeInternal {
			return true
		}
		lIP, lPort, rIP, rPort := evt.SrcIP, evt.SrcPort, evt.DstIP, evt.DstPort
		if evt.Direction == model.DirIn {
			lIP, lPort, rIP, rPort = evt.DstIP, evt.DstPort, evt.SrcIP, evt.SrcPort
		}

		var pm proc.ProcessMeta
		if evt.IsForwarded {
			pm = proc.ProcessMeta{UID: -1, ServiceUnit: "docker-forward"}
		} else {
			pm = resolver.ResolvePacket(evt.Protocol, evt.Direction, lIP, lPort, rIP, rPort, evt.UID)
		}
		pktCtx := model.PacketContext{
			Direction:     evt.Direction,
			Protocol:      evt.Protocol,
			IsForwarded:   evt.IsForwarded,
			LocalIP:       lIP,
			LocalPort:     lPort,
			RemoteIP:      rIP,
			RemotePort:    rPort,
			InterfaceName: evt.InterfaceName,
			PID:           pm.PID,
			PPID:          pm.PPID,
			ExePath:       pm.ExePath,
			ExeSha256:     pm.Sha256,
			ServiceUnit:   pm.ServiceUnit,
			UserName:      pm.UserName,
			UID:           pm.UID,
			CommandLine:   pm.CommandLine,
		}

		cfgMu.RLock()
		curCfg := cfg
		cfgMu.RUnlock()

		// Apply active schedule rules and rate-limit enforcement
		nowUtc := time.Now().UTC()
		res := rules.Evaluate(curCfg, pktCtx, nowUtc)
		res = rateLimiter.Enforce(curCfg, pktCtx, res, nowUtc)

		if curCfg.Mode == model.ModeLearning && pm.ExePath != "" {
			cfgMu.Lock()
			if !seenLearned[pm.ExePath] {
				seenLearned[pm.ExePath] = true
				exists := false
				for _, ex := range cfg.AppExceptions {
					if strings.EqualFold(ex.Target, pm.ExePath) {
						exists = true
						break
					}
				}
				if !exists {
					learnedEx := model.AppException{
						ID:          fmt.Sprintf("learn-%d", time.Now().UnixNano()),
						SubjectKind: model.SubjectExe,
						Target:      pm.ExePath,
						Comment:     "[Auto-Learned] Review before switching to Normal",
					}
					if evt.Direction == model.DirOut {
						learnedEx.PolicyKind = model.PolicyOutboundOnly
					} else {
						learnedEx.PolicyKind = model.PolicyOnlyPorts
						if strings.EqualFold(evt.Protocol, "UDP") {
							learnedEx.InUdpPorts = strconv.Itoa(lPort)
						} else {
							learnedEx.InTcpPorts = strconv.Itoa(lPort)
						}
					}
					cfg.AppExceptions = append(cfg.AppExceptions, learnedEx)
					select {
					case learnSaveCh <- struct{}{}:
					default:
					}
				}
			}
			cfgMu.Unlock()
		}

		if !res.Allow {
			procName := "kernel"
			if pm.ExePath != "" {
				procName = filepath.Base(pm.ExePath)
			} else if pm.UserName != "" {
				procName = "uid:" + pm.UserName
			}
			appendLog(model.BlockLogEntry{
				ID:            fmt.Sprintf("%d-%d", nowUtc.UnixNano(), evt.PacketID),
				TimestampUtc:  nowUtc,
				EventType:     "BLOCK",
				Direction:     evt.Direction,
				Protocol:      evt.Protocol,
				InterfaceName: evt.InterfaceName,
				LocalIP:       lIP,
				LocalPort:     lPort,
				RemoteIP:      rIP,
				RemotePort:    rPort,
				Network:       rules.ClassifyNetwork(rIP),
				PID:           pm.PID,
				PPID:          pm.PPID,
				ExePath:       pm.ExePath,
				ProcessName:   procName,
				ServiceUnit:   pm.ServiceUnit,
				UserName:      pm.UserName,
				CommandLine:   pm.CommandLine,
				Reason:        res.ReasonLabel,
			})

			if curCfg.Webhook.Enabled && curCfg.Webhook.AlertOnHashGuard && res.ReasonLabel == "Executable Hash Guard Mismatch" {
				notifier.SendAsync(curCfg.Webhook, "hash:"+pm.ExePath, "Binary Hash Mismatch", fmt.Sprintf("%s tried connecting to %s:%d", pm.ExePath, rIP, rPort))
			}

			// Brute-force Auto-Ban tracker (protects loopback, LAN, and admin whitelisted IPs)
			if curCfg.AutoBan.Enabled && evt.Direction == model.DirIn && rIP != "" {
				if rules.ShouldAutoBanIp(curCfg, rIP) {
					win := time.Duration(curCfg.AutoBan.WindowSec) * time.Second
					if win <= 0 {
						win = 60 * time.Second
					}
					thresh := curCfg.AutoBan.Threshold
					if thresh <= 0 {
						thresh = 15
					}
					banMu.Lock()
					cutoff := nowUtc.Add(-win)
					var recent []time.Time
					for _, ts := range hitWindow[rIP] {
						if ts.After(cutoff) {
							recent = append(recent, ts)
						}
					}
					recent = append(recent, nowUtc)
					shouldBan := len(recent) >= thresh
					if shouldBan {
						delete(hitWindow, rIP)
					} else {
						hitWindow[rIP] = recent
					}
					banMu.Unlock()

					if shouldBan {
						cfgMu.Lock()
						already := false
						banId := "autoban-" + strings.ReplaceAll(strings.ReplaceAll(rIP, ":", "_"), ".", "_")
						for _, lr := range cfg.LanRules {
							if lr.ID == banId || (lr.Enabled && strings.EqualFold(lr.Address, rIP) && strings.EqualFold(lr.InboundAction, "Block")) {
								already = true
								break
							}
						}
						if !already {
							durMins := curCfg.AutoBan.DurationMins
							if durMins <= 0 {
								durMins = 30
							}
							exp := nowUtc.Add(time.Duration(durMins) * time.Minute)
							cfg.LanRules = append(cfg.LanRules, model.LanIpRule{
								ID:             banId,
								Enabled:        true,
								Address:        rIP,
								Protocol:       "any",
								InboundAction:  "Block",
								OutboundAction: "Block",
								Note:           fmt.Sprintf("[Auto-Ban %dm] %d blocks in %ds", durMins, thresh, int(win.Seconds())),
								ExpiresAtUtc:   &exp,
							})
							cfgMu.Unlock()
							go func() {
								_ = applyLatestConfig()
							}()
							appendLog(model.BlockLogEntry{
								ID:           fmt.Sprintf("ban-%d", nowUtc.UnixNano()),
								TimestampUtc: nowUtc,
								EventType:    "BLOCK",
								Direction:    evt.Direction,
								Protocol:     evt.Protocol,
								RemoteIP:     rIP,
								RemotePort:   lPort,
								Network:      rules.ClassifyNetwork(rIP),
								ProcessName:  "auto-ban",
								Reason:       fmt.Sprintf("Auto-Banned %s for %dm", rIP, durMins),
							})
							if curCfg.Webhook.AlertOnAutoBan || curCfg.Webhook.AlertOnPortScan {
								notifier.SendAsync(curCfg.Webhook, "ban:"+rIP, "Auto-Ban Triggered", fmt.Sprintf("Banned %s for %d mins after %d blocked hits (port %d)", rIP, durMins, thresh, lPort))
							}
						} else {
							cfgMu.Unlock()
						}
					}
				}
			}
		}

		return res.Allow
	})
}

func refreshDockerRuleIps(cfg *model.ServerConfig) bool {
	if len(cfg.DockerRules) == 0 {
		return false
	}
	hasContainerRule := false
	for _, dr := range cfg.DockerRules {
		if dr.Enabled && dr.ContainerName != "" && !strings.HasPrefix(dr.ContainerName, "bridge:") && !strings.Contains(dr.Address, "/") {
			hasContainerRule = true
			break
		}
	}
	if !hasContainerRule {
		return false
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	raw, err := exec.Command("sh", "-c", "ids=$(docker ps -q 2>/dev/null); [ -n \"$ids\" ] && docker inspect --format '{{.Name}}|{{range $k,$v := .NetworkSettings.Networks}}{{if $v.IPAddress}}{{$v.IPAddress}},{{end}}{{end}}' $ids 2>/dev/null || true").Output()
	if err != nil || len(raw) == 0 {
		return false
	}
	byName := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.TrimPrefix(strings.TrimSpace(parts[0]), "/")
		ips := strings.Trim(strings.TrimSpace(parts[1]), ",")
		if name != "" && ips != "" {
			byName[strings.ToLower(name)] = ips
		}
	}
	changed := false
	for i := range cfg.DockerRules {
		dr := &cfg.DockerRules[i]
		if !dr.Enabled || dr.ContainerName == "" || strings.HasPrefix(dr.ContainerName, "bridge:") || strings.Contains(dr.Address, "/") {
			continue
		}
		if curIps, ok := byName[strings.ToLower(dr.ContainerName)]; ok && curIps != dr.Address {
			dr.Address = curIps
			changed = true
		}
	}
	return changed
}

func syncModeHandover(cfgPath string, cfg *model.ServerConfig) error {
	if cfg.Mode == model.ModeDisabled {
		_ = nft.Remove()
		compat.RestoreNative(compat.DefaultStatePath)
		return nil
	}
	if err := nft.Apply(*cfg, QueueNum); err != nil {
		fmt.Fprintf(os.Stderr, "nft.Apply error: %v\n", err)
		return err
	}
	prevCnt := len(cfg.AppExceptions) + len(cfg.LanRules)
	compat.TakeOver(compat.DefaultStatePath, cfg, false)
	if len(cfg.AppExceptions)+len(cfg.LanRules) != prevCnt {
		_ = rules.SaveConfigAtomic(cfgPath, *cfg)
	}
	return nil
}

func applyAndNotify(cfgPath, sockPath string, cfg model.ServerConfig) error {
	compat.DeduplicateConfigRules(&cfg)
	if err := rules.SaveConfigAtomic(cfgPath, cfg); err != nil {
		return err
	}
	if err := notifyDaemon(sockPath, "RELOAD"); err != nil {
		if !strings.HasPrefix(err.Error(), "ERR:") {
			return syncModeHandover(cfgPath, &cfg)
		}
		return err
	}
	return nil
}

func notifyDaemon(sockPath, msg string) error {
	c, err := net.DialTimeout("unix", sockPath, 1500*time.Millisecond)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(msg + "\n"))
	if err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, _ := c.Read(buf)
	resp := strings.TrimSpace(string(buf[:n]))
	if strings.HasPrefix(resp, "ERR:") {
		return fmt.Errorf("%s", resp)
	}
	return nil
}

func isSocketReachable(sockPath string) bool {
	c, err := net.DialTimeout("unix", sockPath, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func tailFileLines(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	const maxTailBytes int64 = 512 * 1024
	fi, err := f.Stat()
	if err != nil {
		return nil
	}
	offset := int64(0)
	if fi.Size() > maxTailBytes {
		offset = fi.Size() - maxTailBytes
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil
		}
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil
	}
	s := string(raw)
	if offset > 0 {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 && nl+1 < len(s) {
			s = s[nl+1:]
		}
	}
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil
	}
	if len(lines) > n {
		return lines[len(lines)-n:]
	}
	return lines
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func runInspectReport() string {
	var b strings.Builder
	sections := []struct {
		Title string
		Cmd   string
	}{
		{"NFTABLES (table inet linuxfw)", "LC_ALL=C nft list table inet linuxfw 2>&1 || true"},
		{"UFW (show added / status)", "LC_ALL=C ufw show added 2>/dev/null; echo '---'; LC_ALL=C ufw status numbered 2>/dev/null || true"},
		{"FIREWALLD (list-all)", "LC_ALL=C (firewall-cmd --list-all 2>/dev/null || firewall-offline-cmd --list-all 2>/dev/null || echo 'not installed')"},
		{"DOCKER CONTAINERS", "LC_ALL=C docker ps --format 'table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}' 2>/dev/null || echo 'docker unavailable'"},
		{"LISTENING SOCKETS (ss -tulnp)", "LC_ALL=C ss -tulnp 2>/dev/null || true"},
	}
	for _, s := range sections {
		b.WriteString("=== " + s.Title + " ===\n")
		out, _ := exec.Command("sh", "-c", s.Cmd).CombinedOutput()
		b.WriteString(strings.TrimSpace(string(out)))
		b.WriteString("\n\n")
	}
	return b.String()
}

func printHelp() {
	fmt.Println("linuxfw - Lightweight Per-App Linux Firewall Daemon & CLI")
	fmt.Println("Commands: daemon | status | set-mode <mode> | set-config | import-native | restore-native | eval | inspect-nft | backups <list|restore> | test-webhook | logs [N] | reload | version")
}
