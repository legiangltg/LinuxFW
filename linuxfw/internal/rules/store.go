package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"linuxfw/internal/model"
)

const (
	DefaultConfigPath = "/etc/linuxfw/config.json"
	DefaultLogPath    = "/var/log/linuxfw/blocked.jsonl"
	DefaultSocketPath = "/run/linuxfw.sock"
)

func normalizeServerConfig(cfg *model.ServerConfig, fallbackSshPort int) {
	if cfg.Mode == "" {
		cfg.Mode = model.ModeNormal
	}
	if cfg.ProtectedSshPort <= 0 || cfg.ProtectedSshPort > 65535 {
		cfg.ProtectedSshPort = fallbackSshPort
		if cfg.ProtectedSshPort <= 0 {
			cfg.ProtectedSshPort = 22
		}
	}
	if cfg.AutoBan.Threshold <= 0 {
		cfg.AutoBan.Threshold = 15
	}
	if cfg.AutoBan.WindowSec <= 0 {
		cfg.AutoBan.WindowSec = 60
	}
	if cfg.AutoBan.DurationMins <= 0 {
		cfg.AutoBan.DurationMins = 30
	}
	if cfg.Webhook.MinIntervalSec <= 0 {
		cfg.Webhook.MinIntervalSec = 30
	}
	switch cfg.IcmpPingMode {
	case "BlockInternet", "BlockAll", "AllowAll":
	default:
		cfg.IcmpPingMode = "AllowAll"
	}
	if cfg.AppExceptions == nil {
		cfg.AppExceptions = []model.AppException{}
	}
	if cfg.LanRules == nil {
		cfg.LanRules = []model.LanIpRule{}
	}
	if cfg.DockerRules == nil {
		cfg.DockerRules = []model.DockerContainerRule{}
	}
	if cfg.Schedules == nil {
		cfg.Schedules = []model.ScheduleRule{}
	}
}

func LoadConfig(cfgPath string, fallbackSshPort int) (model.ServerConfig, error) {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			cfg := DefaultConfig(fallbackSshPort)
			normalizeServerConfig(&cfg, fallbackSshPort)
			return cfg, nil
		}
		return model.ServerConfig{}, err
	}
	var cfg model.ServerConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return model.ServerConfig{}, err
	}
	normalizeServerConfig(&cfg, fallbackSshPort)
	return cfg, nil
}

func SaveConfigAtomic(cfgPath string, cfg model.ServerConfig) error {
	dir := filepath.Dir(cfgPath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	normalizeServerConfig(&cfg, cfg.ProtectedSshPort)
	cfg.UpdatedAtUtc = time.Now().UTC()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}

	saveBackupSnapshot(cfgPath, data)

	tmp := cfgPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, cfgPath)
}

func BackupDir(cfgPath string) string {
	return filepath.Join(filepath.Dir(cfgPath), "backups")
}

func saveBackupSnapshot(cfgPath string, newData []byte) {
	oldData, err := os.ReadFile(cfgPath)
	if err != nil || len(oldData) == 0 {
		return
	}
	if bytes.Equal(bytes.TrimSpace(oldData), bytes.TrimSpace(newData)) {
		return
	}
	bdir := BackupDir(cfgPath)
	if err := os.MkdirAll(bdir, 0750); err != nil {
		return
	}
	// Skip duplicate backup if identical to latest snapshot
	existing := ListBackups(cfgPath)
	if len(existing) > 0 {
		if prevSnap, err := os.ReadFile(filepath.Join(bdir, existing[0].Name)); err == nil && bytes.Equal(bytes.TrimSpace(prevSnap), bytes.TrimSpace(oldData)) {
			return
		}
	}
	name := fmt.Sprintf("config-%s.json", time.Now().UTC().Format("20060102-150405.000"))
	_ = os.WriteFile(filepath.Join(bdir, name), oldData, 0600)

	// Retain latest 15 snapshots
	all := ListBackups(cfgPath)
	for i := 15; i < len(all); i++ {
		_ = os.Remove(filepath.Join(bdir, all[i].Name))
	}
}

func ListBackups(cfgPath string) []model.ConfigSnapshotInfo {
	bdir := BackupDir(cfgPath)
	ents, err := os.ReadDir(bdir)
	if err != nil {
		return nil
	}
	var out []model.ConfigSnapshotInfo
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if fi, err := e.Info(); err == nil {
			out = append(out, model.ConfigSnapshotInfo{
				Name:      e.Name(),
				SizeBytes: fi.Size(),
				ModTime:   fi.ModTime().UTC(),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ModTime.After(out[j].ModTime)
	})
	return out
}

func RestoreBackup(cfgPath, name string) (model.ServerConfig, error) {
	clean := filepath.Base(strings.TrimSpace(name))
	if clean == "" || clean == "." || !strings.HasSuffix(clean, ".json") {
		return model.ServerConfig{}, fmt.Errorf("invalid snapshot name")
	}
	p := filepath.Join(BackupDir(cfgPath), clean)
	raw, err := os.ReadFile(p)
	if err != nil {
		return model.ServerConfig{}, err
	}
	var cfg model.ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return model.ServerConfig{}, err
	}
	normalizeServerConfig(&cfg, 22)
	return cfg, nil
}

func IsScheduleActiveAt(sr model.ScheduleRule, localNow time.Time) bool {
	if !sr.Enabled {
		return false
	}
	if sr.Kind == "OnceRange" {
		if sr.StartTimeUtc == nil || sr.EndTimeUtc == nil {
			return false
		}
		u := localNow.UTC()
		return !u.Before(*sr.StartTimeUtc) && !u.After(*sr.EndTimeUtc)
	}
	evalNow := localNow
	if sr.UtcOffsetMinutes != nil {
		evalNow = localNow.UTC().Add(time.Duration(*sr.UtcOffsetMinutes) * time.Minute)
	}
	sec := evalNow.Hour()*3600 + evalNow.Minute()*60 + evalNow.Second()
	if sr.StartSeconds <= sr.EndSeconds {
		bit := 1 << uint(evalNow.Weekday())
		return (sr.DaysMask&bit) != 0 && sec >= sr.StartSeconds && sec <= sr.EndSeconds
	}
	todayBit := 1 << uint(evalNow.Weekday())
	yestDay := (int(evalNow.Weekday()) + 6) % 7
	yestBit := 1 << uint(yestDay)
	if (sr.DaysMask&todayBit) != 0 && sec >= sr.StartSeconds {
		return true
	}
	if (sr.DaysMask&yestBit) != 0 && sec <= sr.EndSeconds {
		return true
	}
	return false
}
