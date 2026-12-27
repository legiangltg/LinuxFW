package proc

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"linuxfw/internal/model"
)

type ProcessMeta struct {
	PID         int
	PPID        int
	ExePath     string
	Sha256      string
	UserName    string
	UID         int
	CommandLine string
	ServiceUnit string
}

type Resolver struct {
	mu           sync.Mutex
	inodeCache   map[string]ProcessMeta
	inodeCacheAt time.Time
	hashCache    map[string]cachedHash
	users        map[int]string
}

type cachedHash struct {
	size  int64
	mtime int64
	sum   string
}

func NewResolver() *Resolver {
	return &Resolver{
		inodeCache: make(map[string]ProcessMeta),
		hashCache:  make(map[string]cachedHash),
		users:      loadPasswd(),
	}
}

func (r *Resolver) ResolvePacket(proto string, dir model.Direction, localIP string, localPort int, remoteIP string, remotePort int, uidHint int) ProcessMeta {
	inode := FindSocketInode(proto, dir, localIP, localPort, remoteIP, remotePort)
	if inode != "" {
		if pm := r.lookupByInode(inode); pm.PID > 0 {
			return pm
		}
	}
	if uidHint >= 0 {
		return ProcessMeta{
			UID:      uidHint,
			UserName: r.LookupUser(uidHint),
		}
	}
	return ProcessMeta{UID: -1}
}

func (r *Resolver) LookupUser(uid int) string {
	r.mu.Lock()
	u, ok := r.users[uid]
	r.mu.Unlock()
	if ok {
		return u
	}
	return strconv.Itoa(uid)
}

func (r *Resolver) lookupByInode(inode string) ProcessMeta {
	r.mu.Lock()
	if time.Since(r.inodeCacheAt) < 1500*time.Millisecond {
		if pm, ok := r.inodeCache[inode]; ok {
			r.mu.Unlock()
			return pm
		}
	}
	r.mu.Unlock()

	fresh := r.scanProcSockets()
	r.mu.Lock()
	r.inodeCache = fresh
	r.inodeCacheAt = time.Now()
	pm := fresh[inode]
	r.mu.Unlock()
	return pm
}

func (r *Resolver) scanProcSockets() map[string]ProcessMeta {
	out := make(map[string]ProcessMeta, 128)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}

	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join("/proc", ent.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		var inodes []string
		for _, f := range fds {
			lnk, err := os.Readlink(filepath.Join(fdDir, f.Name()))
			if err == nil && strings.HasPrefix(lnk, "socket:[") && strings.HasSuffix(lnk, "]") {
				ino := lnk[8 : len(lnk)-1]
				inodes = append(inodes, ino)
			}
		}
		if len(inodes) == 0 {
			continue
		}

		pm := r.readProcessMeta(pid)
		for _, ino := range inodes {
			out[ino] = pm
		}
	}
	return out
}

func (r *Resolver) readProcessMeta(pid int) ProcessMeta {
	pStr := strconv.Itoa(pid)
	pm := ProcessMeta{PID: pid, UID: -1}

	if exe, err := os.Readlink(filepath.Join("/proc", pStr, "exe")); err == nil {
		exe = strings.TrimSuffix(exe, " (deleted)")
		pm.ExePath = exe
		pm.Sha256 = r.fileSha256(exe)
	}

	if cmdBytes, err := os.ReadFile(filepath.Join("/proc", pStr, "cmdline")); err == nil {
		s := strings.ReplaceAll(string(cmdBytes), "\x00", " ")
		pm.CommandLine = strings.TrimSpace(s)
	}

	if statBytes, err := os.ReadFile(filepath.Join("/proc", pStr, "stat")); err == nil {
		s := string(statBytes)
		if rp := strings.LastIndexByte(s, ')'); rp > 0 && rp+2 < len(s) {
			fields := strings.Fields(s[rp+2:])
			if len(fields) >= 2 {
				if ppid, err := strconv.Atoi(fields[1]); err == nil {
					pm.PPID = ppid
				}
			}
		}
	}

	if stBytes, err := os.ReadFile(filepath.Join("/proc", pStr, "status")); err == nil {
		for _, line := range strings.Split(string(stBytes), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fs := strings.Fields(line)
				if len(fs) >= 2 {
					if uid, err := strconv.Atoi(fs[1]); err == nil {
						pm.UID = uid
						pm.UserName = r.LookupUser(uid)
					}
				}
				break
			}
		}
	}

	if cgBytes, err := os.ReadFile(filepath.Join("/proc", pStr, "cgroup")); err == nil {
		for _, line := range strings.Split(string(cgBytes), "\n") {
			if idx := strings.Index(line, ".service"); idx > 0 {
				seg := line[:idx+len(".service")]
				if sl := strings.LastIndexByte(seg, '/'); sl >= 0 {
					pm.ServiceUnit = seg[sl+1:]
					break
				}
			}
		}
	}

	return pm
}

func (r *Resolver) fileSha256(path string) string {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 64*1024*1024 {
		return ""
	}
	mt := fi.ModTime().UnixNano()
	sz := fi.Size()

	r.mu.Lock()
	if ch, ok := r.hashCache[path]; ok && ch.size == sz && ch.mtime == mt {
		r.mu.Unlock()
		return ch.sum
	}
	r.mu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))

	r.mu.Lock()
	r.hashCache[path] = cachedHash{size: sz, mtime: mt, sum: sum}
	r.mu.Unlock()
	return sum
}

func FindSocketInode(proto string, dir model.Direction, localIP string, localPort int, remoteIP string, remotePort int) string {
	var files []string
	if strings.EqualFold(proto, "TCP") {
		if strings.Contains(localIP, ":") || strings.Contains(remoteIP, ":") {
			files = []string{"/proc/net/tcp6", "/proc/net/tcp"}
		} else {
			files = []string{"/proc/net/tcp", "/proc/net/tcp6"}
		}
	} else if strings.EqualFold(proto, "UDP") {
		if strings.Contains(localIP, ":") || strings.Contains(remoteIP, ":") {
			files = []string{"/proc/net/udp6", "/proc/net/udp"}
		} else {
			files = []string{"/proc/net/udp", "/proc/net/udp6"}
		}
	} else {
		return ""
	}

	lIP := net.ParseIP(localIP)
	rIP := net.ParseIP(remoteIP)

	var fallbackInode string
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		for i := 1; i < len(lines); i++ {
			fields := strings.Fields(lines[i])
			if len(fields) < 10 {
				continue
			}
			lip, lp := decodeProcAddr(fields[1])
			rip, rp := decodeProcAddr(fields[2])
			inode := fields[9]
			if inode == "0" || inode == "" {
				continue
			}
			if lp != localPort {
				continue
			}
			if dir == model.DirOut {
				if rp == remotePort && (rIP == nil || rip == nil || rip.Equal(rIP)) && (lIP == nil || lip == nil || lip.Equal(lIP) || lip.IsUnspecified()) {
					return inode
				}
				if rp == 0 && (lip == nil || lIP == nil || lip.Equal(lIP) || lip.IsUnspecified()) {
					fallbackInode = inode
				}
			} else {
				// Inbound: match listening socket on localPort
				if rp == 0 && (lIP == nil || lip == nil || lip.IsUnspecified() || lip.Equal(lIP)) {
					return inode
				}
				if rp == remotePort && (rIP == nil || rip == nil || rip.Equal(rIP)) {
					fallbackInode = inode
				}
			}
		}
	}
	return fallbackInode
}

func decodeProcAddr(hexEp string) (net.IP, int) {
	parts := strings.SplitN(hexEp, ":", 2)
	if len(parts) != 2 {
		return nil, 0
	}
	p64, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return nil, 0
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil {
		return nil, int(p64)
	}
	if len(b) == 4 {
		return net.IPv4(b[3], b[2], b[1], b[0]), int(p64)
	}
	if len(b) == 16 {
		var ip [16]byte
		for w := 0; w < 4; w++ {
			off := w * 4
			ip[off+0] = b[off+3]
			ip[off+1] = b[off+2]
			ip[off+2] = b[off+1]
			ip[off+3] = b[off+0]
		}
		return net.IP(ip[:]), int(p64)
	}
	return nil, int(p64)
}

func loadPasswd() map[int]string {
	m := map[int]string{0: "root"}
	raw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fs := strings.Split(line, ":")
		if len(fs) >= 3 {
			if uid, err := strconv.Atoi(fs[2]); err == nil {
				m[uid] = fs[0]
			}
		}
	}
	return m
}

func DetectOSMeta() (pretty, distroID, selinuxMode, kernel string) {
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				pretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"\r\n ")
			} else if strings.HasPrefix(line, "ID=") {
				distroID = strings.Trim(strings.TrimPrefix(line, "ID="), "\"\r\n ")
			}
		}
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(string(raw))
	}
	selinuxMode = "Disabled"
	if data, err := os.ReadFile("/sys/fs/selinux/enforce"); err == nil {
		if strings.TrimSpace(string(data)) == "1" {
			selinuxMode = "Enforcing"
		} else {
			selinuxMode = "Permissive"
		}
	} else if _, err := os.Stat("/etc/apparmor"); err == nil {
		selinuxMode = "AppArmor"
	}
	if pretty == "" {
		pretty = fmt.Sprintf("Linux %s", kernel)
	}
	return
}
