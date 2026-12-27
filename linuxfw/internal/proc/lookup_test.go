package proc

import "testing"

func TestDecodeProcAddrIPv4AndV6(t *testing.T) {
	// 192.168.1.31 -> little-endian 32-bit word: 1F01A8C0 : 0050 (port 80)
	ip4, p4 := decodeProcAddr("1F01A8C0:0050")
	if ip4 == nil || ip4.String() != "192.168.1.31" || p4 != 80 {
		t.Fatalf("unexpected ipv4 decode: %v:%d", ip4, p4)
	}

	// ::1 -> 00000000 00000000 00000000 01000000 : 1F90 (8080)
	ip6, p6 := decodeProcAddr("00000000000000000000000001000000:1F90")
	if ip6 == nil || ip6.String() != "::1" || p6 != 8080 {
		t.Fatalf("unexpected ipv6 decode: %v:%d", ip6, p6)
	}
}
