package nfq

import (
	"encoding/binary"
	"testing"
)

func TestParseIPv4TcpPacket(t *testing.T) {
	pkt := make([]byte, 40)
	pkt[0] = 0x45 // v4, ihl=5 (20 bytes)
	pkt[9] = 6    // TCP
	copy(pkt[12:16], []byte{172, 16, 10, 54})
	copy(pkt[16:20], []byte{172, 16, 10, 233})
	binary.BigEndian.PutUint16(pkt[20:22], 54321)
	binary.BigEndian.PutUint16(pkt[22:24], 8080)

	proto, src, sp, dst, dp, ok := ParseIPPacket(pkt)
	if !ok || proto != "TCP" || src != "172.16.10.54" || sp != 54321 || dst != "172.16.10.233" || dp != 8080 {
		t.Fatalf("unexpected parse result: ok=%v proto=%s %s:%d -> %s:%d", ok, proto, src, sp, dst, dp)
	}
}

func TestParseIPv6UdpPacket(t *testing.T) {
	pkt := make([]byte, 48)
	pkt[0] = 0x60 // v6
	pkt[6] = 17   // UDP
	copy(pkt[8:24], []byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	copy(pkt[24:40], []byte{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(pkt[40:42], 5353)
	binary.BigEndian.PutUint16(pkt[42:44], 5353)

	proto, src, sp, dst, dp, ok := ParseIPPacket(pkt)
	if !ok || proto != "UDP" || src != "fe80::1" || sp != 5353 || dst != "ff02::2" || dp != 5353 {
		t.Fatalf("unexpected IPv6 parse: ok=%v proto=%s %s:%d -> %s:%d", ok, proto, src, sp, dst, dp)
	}
}
