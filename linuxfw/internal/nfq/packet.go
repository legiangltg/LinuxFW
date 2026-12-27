package nfq

import (
	"encoding/binary"
	"net"

	"linuxfw/internal/model"
)

type PacketEvent struct {
	PacketID         uint32
	Direction        model.Direction
	IsForwarded      bool
	IsBridgeInternal bool
	Protocol         string
	SrcIP         string
	SrcPort       int
	DstIP         string
	DstPort       int
	InterfaceName string
	UID           int // -1 if unavailable
}

func ParseIPPacket(payload []byte) (proto string, srcIP string, srcPort int, dstIP string, dstPort int, ok bool) {
	if len(payload) < 1 {
		return "", "", 0, "", 0, false
	}
	ver := payload[0] >> 4
	if ver == 4 {
		if len(payload) < 20 {
			return "", "", 0, "", 0, false
		}
		ihl := int(payload[0]&0x0f) * 4
		if ihl < 20 || len(payload) < ihl {
			return "", "", 0, "", 0, false
		}
		p := payload[9]
		srcIP = net.IP(payload[12:16]).String()
		dstIP = net.IP(payload[16:20]).String()
		proto, srcPort, dstPort = parseL4(p, payload[ihl:])
		return proto, srcIP, srcPort, dstIP, dstPort, true
	}

	if ver == 6 {
		if len(payload) < 40 {
			return "", "", 0, "", 0, false
		}
		next := payload[6]
		srcIP = net.IP(payload[8:24]).String()
		dstIP = net.IP(payload[24:40]).String()
		off := 40
		// Walk common IPv6 extension headers
		for i := 0; i < 6 && off+2 <= len(payload); i++ {
			if next == 0 || next == 43 || next == 60 {
				hdrLen := (int(payload[off+1]) + 1) * 8
				if off+hdrLen > len(payload) {
					break
				}
				next = payload[off]
				off += hdrLen
			} else if next == 44 {
				if off+8 > len(payload) {
					break
				}
				next = payload[off]
				off += 8
			} else {
				break
			}
		}
		if off <= len(payload) {
			proto, srcPort, dstPort = parseL4(next, payload[off:])
		} else {
			proto = protoName(next)
		}
		return proto, srcIP, srcPort, dstIP, dstPort, true
	}

	return "", "", 0, "", 0, false
}

func parseL4(p byte, l4 []byte) (string, int, int) {
	name := protoName(p)
	if (p == 6 || p == 17) && len(l4) >= 4 {
		sp := int(binary.BigEndian.Uint16(l4[0:2]))
		dp := int(binary.BigEndian.Uint16(l4[2:4]))
		return name, sp, dp
	}
	return name, 0, 0
}

func protoName(p byte) string {
	switch p {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 1:
		return "ICMP"
	case 58:
		return "ICMPv6"
	default:
		return "RAW"
	}
}
