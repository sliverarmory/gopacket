// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package bpfexpr

import (
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestCompileRejectsUnsupportedInputs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		linkType      layers.LinkType
		captureLength int
		expr          string
		wantErr       string
	}{
		{
			name:          "unsupported link type",
			linkType:      layers.LinkTypeLinuxSLL,
			captureLength: 1500,
			expr:          "tcp",
			wantErr:       "unsupported link type",
		},
		{
			name:          "invalid capture length",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 0,
			expr:          "tcp",
			wantErr:       "invalid capture length",
		},
		{
			name:          "blank filter",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 1500,
			expr:          "",
			wantErr:       "blank filter",
		},
		{
			name:          "incomplete host",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 1500,
			expr:          "host",
			wantErr:       "missing value for host",
		},
		{
			name:          "missing direction qualifier",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 1500,
			expr:          "src",
			wantErr:       "missing qualifier after direction",
		},
		{
			name:          "unbalanced parentheses",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 1500,
			expr:          "(tcp or udp",
			wantErr:       "missing closing parenthesis",
		},
		{
			name:          "hostname not supported",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 1500,
			expr:          "host example.com",
			wantErr:       "unsupported host value",
		},
		{
			name:          "tcp host rejected",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 1500,
			expr:          "tcp host 10.0.0.1",
			wantErr:       "address filters only support",
		},
		{
			name:          "ip mac rejected",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 1500,
			expr:          "ip host aa:bb:cc:dd:ee:ff",
			wantErr:       "MAC address is only valid",
		},
		{
			name:          "portrange missing high",
			linkType:      layers.LinkTypeEthernet,
			captureLength: 1500,
			expr:          "portrange 80",
			wantErr:       "invalid portrange",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Compile(tt.linkType, tt.captureLength, tt.expr)
			if err == nil {
				t.Fatalf("Compile(%q) unexpectedly succeeded", tt.expr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Compile(%q) error = %q, want substring %q", tt.expr, err, tt.wantErr)
			}
		})
	}
}

func TestMatcherMatchesSupportedExpressions(t *testing.T) {
	t.Parallel()

	fixtures := newFixtures(t)

	tests := []struct {
		name    string
		expr    string
		match   [][]byte
		nomatch [][]byte
	}{
		{
			name:    "tcp",
			expr:    "tcp",
			match:   [][]byte{fixtures.tcp, fixtures.ipv6TCP, fixtures.samePortTCP},
			nomatch: [][]byte{fixtures.udp, fixtures.arp, fixtures.icmp},
		},
		{
			name:    "udp",
			expr:    "udp",
			match:   [][]byte{fixtures.udp},
			nomatch: [][]byte{fixtures.tcp, fixtures.arp, fixtures.icmp},
		},
		{
			name:    "icmp",
			expr:    "icmp",
			match:   [][]byte{fixtures.icmp},
			nomatch: [][]byte{fixtures.tcp, fixtures.udp, fixtures.arp},
		},
		{
			name:    "arp",
			expr:    "arp",
			match:   [][]byte{fixtures.arp},
			nomatch: [][]byte{fixtures.tcp, fixtures.udp, fixtures.icmp},
		},
		{
			name:    "host",
			expr:    "host 10.0.0.1",
			match:   [][]byte{fixtures.tcp, fixtures.arp},
			nomatch: [][]byte{fixtures.udp, fixtures.ipv6TCP},
		},
		{
			name:    "src host",
			expr:    "src host 10.0.0.1",
			match:   [][]byte{fixtures.tcp, fixtures.arp},
			nomatch: [][]byte{fixtures.udp, fixtures.icmp},
		},
		{
			name:    "dst host",
			expr:    "dst host 10.0.0.2",
			match:   [][]byte{fixtures.tcp, fixtures.arp},
			nomatch: [][]byte{fixtures.udp, fixtures.icmp},
		},
		{
			name:    "src or dst host",
			expr:    "src or dst host 192.168.1.53",
			match:   [][]byte{fixtures.udp},
			nomatch: [][]byte{fixtures.tcp, fixtures.icmp},
		},
		{
			name:    "net",
			expr:    "net 10.0.0.0/24",
			match:   [][]byte{fixtures.tcp, fixtures.arp},
			nomatch: [][]byte{fixtures.udp, fixtures.ipv6TCP},
		},
		{
			name:    "ip6 src net",
			expr:    "ip6 src net 2001:db8::/32",
			match:   [][]byte{fixtures.ipv6TCP},
			nomatch: [][]byte{fixtures.tcp, fixtures.udp},
		},
		{
			name:    "tcp port",
			expr:    "tcp port 443",
			match:   [][]byte{fixtures.tcp, fixtures.samePortTCP},
			nomatch: [][]byte{fixtures.udp, fixtures.icmp},
		},
		{
			name:    "named tcp port",
			expr:    "tcp port https",
			match:   [][]byte{fixtures.tcp, fixtures.samePortTCP},
			nomatch: [][]byte{fixtures.udp, fixtures.icmp},
		},
		{
			name:    "dst port",
			expr:    "dst port 53",
			match:   [][]byte{fixtures.udp},
			nomatch: [][]byte{fixtures.tcp, fixtures.icmp},
		},
		{
			name:    "src or dst port",
			expr:    "src or dst port 53",
			match:   [][]byte{fixtures.udp},
			nomatch: [][]byte{fixtures.tcp, fixtures.icmp},
		},
		{
			name:    "src and dst port",
			expr:    "src and dst port 443",
			match:   [][]byte{fixtures.samePortTCP},
			nomatch: [][]byte{fixtures.tcp, fixtures.udp},
		},
		{
			name:    "portrange",
			expr:    "portrange 1000-2000",
			match:   [][]byte{fixtures.udp},
			nomatch: [][]byte{fixtures.tcp, fixtures.icmp},
		},
		{
			name:    "ether src shorthand",
			expr:    "ether src aa:bb:cc:dd:ee:ff",
			match:   [][]byte{fixtures.arp},
			nomatch: [][]byte{fixtures.tcp, fixtures.udp},
		},
		{
			name:    "ether host keyword",
			expr:    "ether host ff:ee:dd:cc:bb:aa",
			match:   [][]byte{fixtures.arp},
			nomatch: [][]byte{fixtures.tcp, fixtures.udp},
		},
		{
			name:    "ipv6",
			expr:    "ip6 and tcp",
			match:   [][]byte{fixtures.ipv6TCP},
			nomatch: [][]byte{fixtures.tcp, fixtures.udp},
		},
		{
			name:    "compound",
			expr:    "tcp and src host 10.0.0.1 and dst port 443",
			match:   [][]byte{fixtures.tcp},
			nomatch: [][]byte{fixtures.samePortTCP, fixtures.udp, fixtures.icmp},
		},
		{
			name:    "or",
			expr:    "arp or udp port 53",
			match:   [][]byte{fixtures.arp, fixtures.udp},
			nomatch: [][]byte{fixtures.tcp, fixtures.icmp},
		},
		{
			name:    "not",
			expr:    "not arp and tcp",
			match:   [][]byte{fixtures.tcp, fixtures.ipv6TCP, fixtures.samePortTCP},
			nomatch: [][]byte{fixtures.arp, fixtures.udp, fixtures.icmp},
		},
		{
			name:    "parentheses",
			expr:    "not (arp or udp)",
			match:   [][]byte{fixtures.tcp, fixtures.icmp, fixtures.ipv6TCP},
			nomatch: [][]byte{fixtures.arp, fixtures.udp},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matcher := mustCompile(t, tt.expr, 1500)

			for _, packet := range tt.match {
				matched, err := matcher.Match(packet)
				if err != nil {
					t.Fatalf("Match(%q) returned error: %v", tt.expr, err)
				}
				if !matched {
					t.Fatalf("expected %q to match packet", tt.expr)
				}
			}

			for _, packet := range tt.nomatch {
				matched, err := matcher.Match(packet)
				if err != nil {
					t.Fatalf("Match(%q) returned error: %v", tt.expr, err)
				}
				if matched {
					t.Fatalf("expected %q not to match packet", tt.expr)
				}
			}
		})
	}
}

func TestMatcherBooleanPrecedenceAndImplicitAnd(t *testing.T) {
	t.Parallel()

	fixtures := newFixtures(t)

	precedence := mustCompile(t, "arp or udp and dst port 53", 1500)
	assertMatch(t, precedence, fixtures.arp, true)
	assertMatch(t, precedence, fixtures.udp, true)
	assertMatch(t, precedence, mustSerializeEthernetIPv4UDP(t,
		net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x03},
		net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x04},
		net.IP{192, 168, 1, 20},
		net.IP{192, 168, 1, 21},
		53,
		9999,
	), false)

	implicitAnd := mustCompile(t, "tcp dst port 443", 1500)
	assertMatch(t, implicitAnd, fixtures.tcp, true)
	assertMatch(t, implicitAnd, fixtures.samePortTCP, true)
	assertMatch(t, implicitAnd, fixtures.udp, false)
}

func TestMatcherHonorsCaptureLength(t *testing.T) {
	t.Parallel()

	fixtures := newFixtures(t)
	matcher := mustCompile(t, "tcp port 443", 20)

	matched, err := matcher.Match(fixtures.tcp)
	if err != nil {
		t.Fatalf("Match returned error: %v", err)
	}
	if matched {
		t.Fatal("expected truncated capture not to satisfy tcp port 443")
	}
}

func TestMatchRejectsNilMatcher(t *testing.T) {
	t.Parallel()

	var matcher *Matcher
	if _, err := matcher.Match([]byte{1, 2, 3}); err == nil {
		t.Fatal("expected nil matcher error")
	}
}

type fixtures struct {
	tcp         []byte
	udp         []byte
	samePortTCP []byte
	ipv6TCP     []byte
	icmp        []byte
	arp         []byte
}

func newFixtures(t *testing.T) fixtures {
	t.Helper()

	return fixtures{
		tcp: mustSerializeEthernetIPv4TCP(t,
			net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
			net.HardwareAddr{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
			net.IP{10, 0, 0, 1},
			net.IP{10, 0, 0, 2},
			12345,
			443,
		),
		udp: mustSerializeEthernetIPv4UDP(t,
			net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01},
			net.HardwareAddr{0xde, 0xad, 0xbe, 0xef, 0x00, 0x02},
			net.IP{192, 168, 1, 10},
			net.IP{192, 168, 1, 53},
			1053,
			53,
		),
		samePortTCP: mustSerializeEthernetIPv4TCP(t,
			net.HardwareAddr{0x01, 0x23, 0x45, 0x67, 0x89, 0xab},
			net.HardwareAddr{0xba, 0x98, 0x76, 0x54, 0x32, 0x10},
			net.IP{10, 10, 10, 10},
			net.IP{10, 10, 10, 20},
			443,
			443,
		),
		ipv6TCP: mustSerializeEthernetIPv6TCP(t,
			net.HardwareAddr{0x10, 0x11, 0x12, 0x13, 0x14, 0x15},
			net.HardwareAddr{0x20, 0x21, 0x22, 0x23, 0x24, 0x25},
			net.ParseIP("2001:db8::1"),
			net.ParseIP("2001:db8::2"),
			4444,
			8443,
		),
		icmp: mustSerializeEthernetIPv4ICMP(t,
			net.IP{1, 1, 1, 1},
			net.IP{8, 8, 8, 8},
		),
		arp: mustSerializeARP(t,
			net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
			net.HardwareAddr{0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa},
			net.IP{10, 0, 0, 1},
			net.IP{10, 0, 0, 2},
		),
	}
}

func mustCompile(t *testing.T, expr string, captureLength int) *Matcher {
	t.Helper()

	matcher, err := Compile(layers.LinkTypeEthernet, captureLength, expr)
	if err != nil {
		t.Fatalf("Compile(%q) failed: %v", expr, err)
	}
	return matcher
}

func assertMatch(t *testing.T, matcher *Matcher, packet []byte, want bool) {
	t.Helper()

	matched, err := matcher.Match(packet)
	if err != nil {
		t.Fatalf("Match returned error: %v", err)
	}
	if matched != want {
		t.Fatalf("Match() = %v, want %v", matched, want)
	}
}

func mustSerializeEthernetIPv4TCP(t *testing.T, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    srcIP.To4(),
		DstIP:    dstIP.To4(),
		Protocol: layers.IPProtocolTCP,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		SYN:     true,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum failed: %v", err)
	}
	return mustSerializeLayers(t, eth, ip, tcp, gopacket.Payload([]byte("hello")))
}

func mustSerializeEthernetIPv4UDP(t *testing.T, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    srcIP.To4(),
		DstIP:    dstIP.To4(),
		Protocol: layers.IPProtocolUDP,
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(srcPort),
		DstPort: layers.UDPPort(dstPort),
	}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum failed: %v", err)
	}
	return mustSerializeLayers(t, eth, ip, udp, gopacket.Payload([]byte("dns")))
}

func mustSerializeEthernetIPv6TCP(t *testing.T, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeIPv6,
	}
	ip := &layers.IPv6{
		Version:    6,
		HopLimit:   64,
		SrcIP:      srcIP.To16(),
		DstIP:      dstIP.To16(),
		NextHeader: layers.IPProtocolTCP,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		SYN:     true,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum failed: %v", err)
	}
	return mustSerializeLayers(t, eth, ip, tcp, gopacket.Payload([]byte("ipv6")))
}

func mustSerializeEthernetIPv4ICMP(t *testing.T, srcIP, dstIP net.IP) []byte {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc},
		DstMAC:       net.HardwareAddr{0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		SrcIP:    srcIP.To4(),
		DstIP:    dstIP.To4(),
		Protocol: layers.IPProtocolICMPv4,
	}
	icmp := &layers.ICMPv4{
		TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0),
		Id:       1,
		Seq:      1,
	}
	return mustSerializeLayers(t, eth, ip, icmp, gopacket.Payload([]byte("ping")))
}

func mustSerializeARP(t *testing.T, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP) []byte {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeARP,
	}
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   append([]byte(nil), srcMAC...),
		SourceProtAddress: append([]byte(nil), srcIP.To4()...),
		DstHwAddress:      append([]byte(nil), dstMAC...),
		DstProtAddress:    append([]byte(nil), dstIP.To4()...),
	}
	return mustSerializeLayers(t, eth, arp)
}

func mustSerializeLayers(t *testing.T, layersToSerialize ...gopacket.SerializableLayer) []byte {
	t.Helper()

	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}, layersToSerialize...); err != nil {
		t.Fatalf("SerializeLayers failed: %v", err)
	}
	return buffer.Bytes()
}
