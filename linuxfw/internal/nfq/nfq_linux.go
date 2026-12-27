//go:build linux

package nfq

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"syscall"
	"unsafe"

	"linuxfw/internal/model"
)

const (
	netlinkNetfilter  = 12
	nfnlSubsysQueue   = 3
	nfqnlMsgPacket    = 0
	nfqnlMsgConfig    = 1
	nfqnlMsgVerdict   = 2
	nlmsgError        = 2
	nlmFRequest       = 1
	nfqnlCfgCmdBind   = 1
	nfqnlCfgCmdUnbind = 2
	nfqnlCfgCmdPfBind = 3
	nfqnlCfgCmdPfUnb  = 4
	nfqnlCopyPacket   = 2

	nfqaPacketHdr = 1
	nfqaVerdictHdr = 2
	nfqaMark      = 3
	nfqaIndev     = 5
	nfqaOutdev    = 6
	nfqaPayload   = 10
	nfqaUid       = 16

	nfqaCfgCmd    = 1
	nfqaCfgParams = 2
	nfqaCfgMask   = 4
	nfqaCfgFlags  = 5

	nfDrop   = 0
	nfAccept = 1

	nfInetLocalIn  = 1
	nfInetForward  = 2
	nfInetLocalOut = 3
)

type Engine struct {
	QueueNum uint16
	fd       int
	mu       sync.Mutex
	closed   bool
	ifCache  map[uint32]string
}

func Open(queueNum uint16) (*Engine, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW, netlinkNetfilter)
	if err != nil {
		return nil, fmt.Errorf("netlink socket failed: %w", err)
	}

	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2*1024*1024)
	tv := syscall.Timeval{Sec: 1, Usec: 0}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("netlink bind failed: %w", err)
	}

	e := &Engine{
		QueueNum: queueNum,
		fd:       fd,
		ifCache:  make(map[uint32]string),
	}

	// Unbind/Bind PF_INET & PF_INET6 (best-effort for older kernels)
	_ = e.sendConfigCmd(syscall.AF_INET, 0, nfqnlCfgCmdPfUnb)
	_ = e.sendConfigCmd(syscall.AF_INET6, 0, nfqnlCfgCmdPfUnb)
	_ = e.sendConfigCmd(syscall.AF_INET, 0, nfqnlCfgCmdPfBind)
	_ = e.sendConfigCmd(syscall.AF_INET6, 0, nfqnlCfgCmdPfBind)

	// Bind queue
	_ = e.sendConfigCmd(syscall.AF_UNSPEC, queueNum, nfqnlCfgCmdUnbind)
	if err := e.sendConfigCmd(syscall.AF_UNSPEC, queueNum, nfqnlCfgCmdBind); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("nfqueue bind %d failed: %w", queueNum, err)
	}

	// Set copy_mode=PACKET(2), copy_range=128
	if err := e.sendCopyMode(queueNum, nfqnlCopyPacket, 128); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("nfqueue set params failed: %w", err)
	}

	// Enable fail-open (0x01) + UID/GID (0x08) if supported by kernel
	_ = e.sendFlags(queueNum, 0x09, 0x09)

	return e, nil
}

func (e *Engine) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.closed && e.fd >= 0 {
		_ = e.sendConfigCmd(syscall.AF_UNSPEC, e.QueueNum, nfqnlCfgCmdUnbind)
		_ = syscall.Close(e.fd)
		e.fd = -1
		e.closed = true
	}
}

func (e *Engine) Run(stopCh <-chan struct{}, handler func(PacketEvent) bool) error {
	buf := make([]byte, 64*1024)
	for {
		select {
		case <-stopCh:
			return nil
		default:
		}

		n, _, err := syscall.Recvfrom(e.fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK || err == syscall.EINTR {
				continue
			}
			if err == syscall.ENOBUFS {
				continue
			}
			e.mu.Lock()
			isClosed := e.closed
			e.mu.Unlock()
			if isClosed {
				return nil
			}
			return err
		}
		if n < 20 {
			continue
		}

		e.handleNetlinkBuffer(buf[:n], handler)
	}
}

func (e *Engine) handleNetlinkBuffer(data []byte, handler func(PacketEvent) bool) {
	off := 0
	for off+16 <= len(data) {
		msgLen := int(binary.LittleEndian.Uint32(data[off : off+4]))
		msgType := binary.LittleEndian.Uint16(data[off+4 : off+6])
		if msgLen < 16 || off+msgLen > len(data) {
			break
		}
		msg := data[off : off+msgLen]
		off += align4(msgLen)

		if msgType == ((nfnlSubsysQueue << 8) | nfqnlMsgPacket) && len(msg) >= 20 {
			evt, ok := e.parsePacketMsg(msg[20:])
			if ok {
				allow := true
				if handler != nil {
					allow = handler(evt)
				}
				_ = e.sendVerdict(evt.PacketID, allow)
			}
		}
	}
}

func (e *Engine) parsePacketMsg(attrs []byte) (PacketEvent, bool) {
	evt := PacketEvent{UID: -1, Direction: model.DirOut}
	var hasHdr bool
	var hook byte
	var inIf, outIf string
	var payload []byte

	off := 0
	for off+4 <= len(attrs) {
		aLen := int(binary.LittleEndian.Uint16(attrs[off : off+2]))
		aType := binary.LittleEndian.Uint16(attrs[off+2 : off+4]) & 0x7FFF
		if aLen < 4 || off+aLen > len(attrs) {
			break
		}
		val := attrs[off+4 : off+aLen]
		off += align4(aLen)

		switch aType {
		case nfqaPacketHdr:
			if len(val) >= 7 {
				evt.PacketID = binary.BigEndian.Uint32(val[0:4])
				hook = val[6]
				hasHdr = true
			}
		case nfqaIndev:
			if len(val) >= 4 {
				idx := binary.BigEndian.Uint32(val[0:4])
				inIf = e.resolveIfName(idx)
			}
		case nfqaOutdev:
			if len(val) >= 4 {
				idx := binary.BigEndian.Uint32(val[0:4])
				outIf = e.resolveIfName(idx)
			}
		case nfqaUid:
			if len(val) >= 4 {
				evt.UID = int(binary.BigEndian.Uint32(val[0:4]))
			}
		case nfqaPayload:
			payload = val
		}
	}

	if !hasHdr {
		return evt, false
	}

	switch hook {
	case nfInetLocalIn:
		evt.Direction = model.DirIn
		evt.InterfaceName = inIf
	case nfInetForward:
		evt.IsForwarded = true
		inBr := isContainerInterface(inIf)
		outBr := isContainerInterface(outIf)
		if inBr && outBr {
			evt.IsBridgeInternal = true
			evt.Direction = model.DirOut
			evt.InterfaceName = outIf
		} else if !inBr && outBr {
			// External/LAN client connecting TO a Docker/container port
			evt.Direction = model.DirIn
			evt.InterfaceName = inIf
		} else {
			// Container initiating Outbound connection (or forwarded out)
			evt.Direction = model.DirOut
			evt.InterfaceName = outIf
		}
	default:
		evt.Direction = model.DirOut
		evt.InterfaceName = outIf
	}
	if len(payload) > 0 {
		proto, sIP, sPort, dIP, dPort, ok := ParseIPPacket(payload)
		if ok {
			evt.Protocol = proto
			evt.SrcIP = sIP
			evt.SrcPort = sPort
			evt.DstIP = dIP
			evt.DstPort = dPort
		}
	}
	return evt, true
}

func isContainerInterface(name string) bool {
	if name == "" {
		return false
	}
	for _, p := range []string{"docker", "br-", "veth", "cni", "flannel", "podman", "lxc", "virbr"} {
		if len(name) >= len(p) && name[:len(p)] == p {
			return true
		}
	}
	return false
}

func (e *Engine) resolveIfName(idx uint32) string {
	if idx == 0 {
		return ""
	}
	if name, ok := e.ifCache[idx]; ok {
		return name
	}
	if ifc, err := net.InterfaceByIndex(int(idx)); err == nil && ifc != nil {
		e.ifCache[idx] = ifc.Name
		return ifc.Name
	}
	return ""
}

func (e *Engine) sendConfigCmd(family uint8, queueNum uint16, cmd uint8) error {
	// nlmsghdr(16) + nfgenmsg(4) + nlattr(4) + cmd(1) + pad(3) = 28 bytes
	buf := make([]byte, 28)
	binary.LittleEndian.PutUint32(buf[0:4], 28)
	binary.LittleEndian.PutUint16(buf[4:6], (nfnlSubsysQueue<<8)|nfqnlMsgConfig)
	binary.LittleEndian.PutUint16(buf[6:8], nlmFRequest)
	binary.LittleEndian.PutUint32(buf[8:12], 1)
	buf[16] = family
	buf[17] = 0
	binary.BigEndian.PutUint16(buf[18:20], queueNum)
	// NFQA_CFG_CMD: len=8 (header4 + cmd1 + pad3 -> actually data len=5, padded 4 -> attr len 8? Wait: nfqnl_msg_config_cmd is {command u8, _pad u8, pf u16} = 4 bytes!)
	// Kernel struct nfqnl_msg_config_cmd = { __u8 command; __u8 _pad; __be16 pf; } = 4 bytes -> nla_len = 8!
	binary.LittleEndian.PutUint16(buf[20:22], 8)
	binary.LittleEndian.PutUint16(buf[22:24], nfqaCfgCmd)
	buf[24] = cmd
	buf[25] = 0
	binary.BigEndian.PutUint16(buf[26:28], uint16(family))
	return e.sendBytes(buf)
}

func (e *Engine) sendCopyMode(queueNum uint16, mode uint8, copyRange uint32) error {
	// struct nfqnl_msg_config_params { __be32 copy_range; __u8 copy_mode; } = 5 bytes -> nla_len=9 -> padded=12
	buf := make([]byte, 32)
	binary.LittleEndian.PutUint32(buf[0:4], 32)
	binary.LittleEndian.PutUint16(buf[4:6], (nfnlSubsysQueue<<8)|nfqnlMsgConfig)
	binary.LittleEndian.PutUint16(buf[6:8], nlmFRequest)
	binary.LittleEndian.PutUint32(buf[8:12], 2)
	buf[16] = syscall.AF_UNSPEC
	binary.BigEndian.PutUint16(buf[18:20], queueNum)
	binary.LittleEndian.PutUint16(buf[20:22], 9)
	binary.LittleEndian.PutUint16(buf[22:24], nfqaCfgParams)
	binary.BigEndian.PutUint32(buf[24:28], copyRange)
	buf[28] = mode
	return e.sendBytes(buf)
}

func (e *Engine) sendFlags(queueNum uint16, flags uint32, mask uint32) error {
	// two u32 attrs (NFQA_CFG_FLAGS + NFQA_CFG_MASK): 16 + 4 + 8 + 8 = 36 bytes
	buf := make([]byte, 36)
	binary.LittleEndian.PutUint32(buf[0:4], 36)
	binary.LittleEndian.PutUint16(buf[4:6], (nfnlSubsysQueue<<8)|nfqnlMsgConfig)
	binary.LittleEndian.PutUint16(buf[6:8], nlmFRequest)
	binary.LittleEndian.PutUint32(buf[8:12], 3)
	buf[16] = syscall.AF_UNSPEC
	binary.BigEndian.PutUint16(buf[18:20], queueNum)

	binary.LittleEndian.PutUint16(buf[20:22], 8)
	binary.LittleEndian.PutUint16(buf[22:24], nfqaCfgFlags)
	binary.BigEndian.PutUint32(buf[24:28], flags)

	binary.LittleEndian.PutUint16(buf[28:30], 8)
	binary.LittleEndian.PutUint16(buf[30:32], nfqaCfgMask)
	binary.BigEndian.PutUint32(buf[32:36], mask)
	return e.sendBytes(buf)
}

func (e *Engine) sendVerdict(packetID uint32, allow bool) error {
	// nlmsghdr(16) + nfgenmsg(4) + nlattr(4) + nfqnl_msg_verdict_hdr(8) = 32 bytes
	var buf [32]byte
	binary.LittleEndian.PutUint32(buf[0:4], 32)
	binary.LittleEndian.PutUint16(buf[4:6], (nfnlSubsysQueue<<8)|nfqnlMsgVerdict)
	binary.LittleEndian.PutUint16(buf[6:8], nlmFRequest)
	buf[16] = syscall.AF_UNSPEC
	binary.BigEndian.PutUint16(buf[18:20], e.QueueNum)
	binary.LittleEndian.PutUint16(buf[20:22], 12)
	binary.LittleEndian.PutUint16(buf[22:24], nfqaVerdictHdr)
	v := uint32(nfDrop)
	if allow {
		v = nfAccept
	}
	binary.BigEndian.PutUint32(buf[24:28], v)
	binary.BigEndian.PutUint32(buf[28:32], packetID)
	return e.sendBytes(buf[:])
}

func (e *Engine) sendBytes(b []byte) error {
	_, err := syscall.Write(e.fd, b)
	return err
}

func align4(n int) int {
	return (n + 3) &^ 3
}

var _ = unsafe.Sizeof(0)
