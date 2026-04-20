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

// Package bpfexpr parses and evaluates a practical tcpdump/libpcap-style
// filter subset without libpcap or cgo.
//
// The current implementation supports Ethernet captures and the expression
// forms used by the project's sniff workflow:
//   - protocol primitives: ether, ip, ip6, arp, rarp, tcp, udp, icmp, icmp6, sctp
//   - address qualifiers: host, net
//   - port qualifiers: port, portrange
//   - direction qualifiers: src, dst, src or dst, src and dst
//   - boolean operators: and, or, not, parentheses
//   - shorthand forms such as "tcp port 443" and "ether src aa:bb:cc:dd:ee:ff"
//
// Hostname resolution, mask-style net syntax, and the full libpcap grammar are
// intentionally not supported.
package bpfexpr

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const ethernetTypeRARP layers.EthernetType = 0x8035

type direction int

const (
	directionEither direction = iota
	directionSrc
	directionDst
	directionSrcOrDst
	directionSrcAndDst
)

type protocol int

const (
	protocolUnset protocol = iota
	protocolEther
	protocolIP
	protocolIP6
	protocolARP
	protocolRARP
	protocolTCP
	protocolUDP
	protocolICMP
	protocolICMP6
	protocolSCTP
)

type kind int

const (
	kindUnset kind = iota
	kindProtocolOnly
	kindHost
	kindNet
	kindPort
	kindPortRange
)

func (k kind) String() string {
	switch k {
	case kindProtocolOnly:
		return "protocol"
	case kindHost:
		return "host"
	case kindNet:
		return "net"
	case kindPort:
		return "port"
	case kindPortRange:
		return "portrange"
	default:
		return "primitive"
	}
}

type node interface {
	match(*packetContext) bool
}

type andNode struct {
	left  node
	right node
}

func (n andNode) match(ctx *packetContext) bool {
	return n.left.match(ctx) && n.right.match(ctx)
}

type orNode struct {
	left  node
	right node
}

func (n orNode) match(ctx *packetContext) bool {
	return n.left.match(ctx) || n.right.match(ctx)
}

type notNode struct {
	child node
}

func (n notNode) match(ctx *packetContext) bool {
	return !n.child.match(ctx)
}

type primitive struct {
	protocol  protocol
	direction direction
	kind      kind

	hostIP   net.IP
	hostNet  *net.IPNet
	hostMAC  net.HardwareAddr
	port     uint16
	portLow  uint16
	portHigh uint16
}

func (p primitive) match(ctx *packetContext) bool {
	switch p.kind {
	case kindProtocolOnly:
		return p.matchProtocol(ctx)
	case kindHost:
		return p.matchHost(ctx)
	case kindNet:
		return p.matchNet(ctx)
	case kindPort:
		return p.matchPort(ctx, p.port, p.port)
	case kindPortRange:
		return p.matchPort(ctx, p.portLow, p.portHigh)
	default:
		return false
	}
}

func (p primitive) matchProtocol(ctx *packetContext) bool {
	switch p.protocol {
	case protocolEther:
		return ctx.eth != nil
	case protocolIP:
		return ctx.ipv4 != nil
	case protocolIP6:
		return ctx.ipv6 != nil
	case protocolARP:
		return ctx.eth != nil && ctx.eth.EthernetType == layers.EthernetTypeARP
	case protocolRARP:
		return ctx.eth != nil && ctx.eth.EthernetType == ethernetTypeRARP
	case protocolTCP:
		return ctx.tcp != nil
	case protocolUDP:
		return ctx.udp != nil
	case protocolICMP:
		return ctx.icmp4 != nil
	case protocolICMP6:
		return ctx.icmp6 != nil
	case protocolSCTP:
		return ctx.sctp != nil
	default:
		return false
	}
}

func (p primitive) matchHost(ctx *packetContext) bool {
	if len(p.hostMAC) > 0 {
		if ctx.eth == nil {
			return false
		}
		return matchDirection(
			p.direction,
			bytes.Equal(ctx.eth.SrcMAC, p.hostMAC),
			bytes.Equal(ctx.eth.DstMAC, p.hostMAC),
		)
	}

	return p.matchIPAddress(ctx, func(ip net.IP) bool {
		return ip != nil && ip.Equal(p.hostIP)
	})
}

func (p primitive) matchNet(ctx *packetContext) bool {
	return p.matchIPAddress(ctx, func(ip net.IP) bool {
		return ip != nil && p.hostNet.Contains(ip)
	})
}

func (p primitive) matchIPAddress(ctx *packetContext, check func(net.IP) bool) bool {
	switch p.protocol {
	case protocolIP:
		return matchDirection(p.direction, check(ctx.ipv4Src()), check(ctx.ipv4Dst()))
	case protocolIP6:
		return matchDirection(p.direction, check(ctx.ipv6Src()), check(ctx.ipv6Dst()))
	case protocolARP:
		return matchDirection(p.direction, check(ctx.arpSrcIP()), check(ctx.arpDstIP()))
	case protocolUnset:
		if isIPv4Value(p.hostIP, p.hostNet) {
			if matchDirection(p.direction, check(ctx.ipv4Src()), check(ctx.ipv4Dst())) {
				return true
			}
			return matchDirection(p.direction, check(ctx.arpSrcIP()), check(ctx.arpDstIP()))
		}
		return matchDirection(p.direction, check(ctx.ipv6Src()), check(ctx.ipv6Dst()))
	default:
		return false
	}
}

func (p primitive) matchPort(ctx *packetContext, low, high uint16) bool {
	pairs := ctx.portPairs(p.protocol)
	for _, pair := range pairs {
		if matchDirection(
			p.direction,
			pair.src >= low && pair.src <= high,
			pair.dst >= low && pair.dst <= high,
		) {
			return true
		}
	}
	return false
}

type portPair struct {
	src uint16
	dst uint16
}

type packetContext struct {
	eth   *layers.Ethernet
	ipv4  *layers.IPv4
	ipv6  *layers.IPv6
	arp   *layers.ARP
	tcp   *layers.TCP
	udp   *layers.UDP
	icmp4 *layers.ICMPv4
	icmp6 *layers.ICMPv6
	sctp  *layers.SCTP
}

func newPacketContext(data []byte) *packetContext {
	packet := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
	ctx := &packetContext{}
	if layer := packet.Layer(layers.LayerTypeEthernet); layer != nil {
		ctx.eth = layer.(*layers.Ethernet)
	}
	if layer := packet.Layer(layers.LayerTypeIPv4); layer != nil {
		ctx.ipv4 = layer.(*layers.IPv4)
	}
	if layer := packet.Layer(layers.LayerTypeIPv6); layer != nil {
		ctx.ipv6 = layer.(*layers.IPv6)
	}
	if layer := packet.Layer(layers.LayerTypeARP); layer != nil {
		ctx.arp = layer.(*layers.ARP)
	}
	if layer := packet.Layer(layers.LayerTypeTCP); layer != nil {
		ctx.tcp = layer.(*layers.TCP)
	}
	if layer := packet.Layer(layers.LayerTypeUDP); layer != nil {
		ctx.udp = layer.(*layers.UDP)
	}
	if layer := packet.Layer(layers.LayerTypeICMPv4); layer != nil {
		ctx.icmp4 = layer.(*layers.ICMPv4)
	}
	if layer := packet.Layer(layers.LayerTypeICMPv6); layer != nil {
		ctx.icmp6 = layer.(*layers.ICMPv6)
	}
	if layer := packet.Layer(layers.LayerTypeSCTP); layer != nil {
		ctx.sctp = layer.(*layers.SCTP)
	}
	return ctx
}

func (c *packetContext) ipv4Src() net.IP {
	if c.ipv4 == nil {
		return nil
	}
	return c.ipv4.SrcIP
}

func (c *packetContext) ipv4Dst() net.IP {
	if c.ipv4 == nil {
		return nil
	}
	return c.ipv4.DstIP
}

func (c *packetContext) ipv6Src() net.IP {
	if c.ipv6 == nil {
		return nil
	}
	return c.ipv6.SrcIP
}

func (c *packetContext) ipv6Dst() net.IP {
	if c.ipv6 == nil {
		return nil
	}
	return c.ipv6.DstIP
}

func (c *packetContext) arpSrcIP() net.IP {
	if c.arp == nil {
		return nil
	}
	return net.IP(c.arp.SourceProtAddress)
}

func (c *packetContext) arpDstIP() net.IP {
	if c.arp == nil {
		return nil
	}
	return net.IP(c.arp.DstProtAddress)
}

func (c *packetContext) portPairs(proto protocol) []portPair {
	switch proto {
	case protocolTCP:
		if c.tcp == nil {
			return nil
		}
		return []portPair{{src: uint16(c.tcp.SrcPort), dst: uint16(c.tcp.DstPort)}}
	case protocolUDP:
		if c.udp == nil {
			return nil
		}
		return []portPair{{src: uint16(c.udp.SrcPort), dst: uint16(c.udp.DstPort)}}
	case protocolSCTP:
		if c.sctp == nil {
			return nil
		}
		return []portPair{{src: uint16(c.sctp.SrcPort), dst: uint16(c.sctp.DstPort)}}
	case protocolUnset:
		var pairs []portPair
		pairs = append(pairs, c.portPairs(protocolTCP)...)
		pairs = append(pairs, c.portPairs(protocolUDP)...)
		pairs = append(pairs, c.portPairs(protocolSCTP)...)
		return pairs
	default:
		return nil
	}
}

// Matcher evaluates a compiled filter expression.
type Matcher struct {
	linkType      layers.LinkType
	captureLength int
	root          node
}

// Compile parses expr for the supplied link type and capture length.
func Compile(linkType layers.LinkType, captureLength int, expr string) (*Matcher, error) {
	if captureLength <= 0 {
		return nil, fmt.Errorf("invalid capture length %d", captureLength)
	}
	if linkType != layers.LinkTypeEthernet {
		return nil, fmt.Errorf("unsupported link type %s (%d)", linkType, linkType)
	}

	tokens, err := tokenize(expr)
	if err != nil {
		return nil, err
	}

	parser := parser{tokens: tokens}
	root, err := parser.parseExpression()
	if err != nil {
		return nil, err
	}
	if !parser.atEnd() {
		return nil, fmt.Errorf("unexpected token %q", parser.peek())
	}

	return &Matcher{
		linkType:      linkType,
		captureLength: captureLength,
		root:          root,
	}, nil
}

// Match evaluates the compiled expression against data.
func (m *Matcher) Match(data []byte) (bool, error) {
	if m == nil || m.root == nil {
		return false, fmt.Errorf("nil matcher")
	}
	if len(data) > m.captureLength {
		data = data[:m.captureLength]
	}
	return m.root.match(newPacketContext(data)), nil
}

type parser struct {
	tokens []string
	pos    int
}

func (p *parser) parseExpression() (node, error) {
	return p.parseOr()
}

func (p *parser) parseOr() (node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = orNode{left: left, right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (node, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}

	for {
		switch strings.ToLower(p.peek()) {
		case "", ")", "or":
			return left, nil
		case "and":
			p.pos++
		}

		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = andNode{left: left, right: right}
	}
}

func (p *parser) parseUnary() (node, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.pos++
		child, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return notNode{child: child}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (node, error) {
	if p.peek() == "(" {
		p.pos++
		expr, err := p.parseExpression()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing closing parenthesis")
		}
		p.pos++
		return expr, nil
	}
	return p.parsePrimitive()
}

func (p *parser) parsePrimitive() (node, error) {
	prim := primitive{
		direction: directionEither,
		protocol:  protocolUnset,
		kind:      kindUnset,
	}

	for {
		consumed := false

		if prim.direction == directionEither {
			if dir, ok := p.tryDirection(); ok {
				prim.direction = dir
				consumed = true
			}
		}

		if prim.protocol == protocolUnset {
			if proto, ok := parseProtocol(p.peek()); ok {
				prim.protocol = proto
				p.pos++
				consumed = true
			}
		}

		if !consumed {
			break
		}
	}

	if isBoundary(p.peek()) {
		if prim.protocol != protocolUnset && prim.direction == directionEither {
			prim.kind = kindProtocolOnly
			if err := prim.validate(); err != nil {
				return nil, err
			}
			return prim, nil
		}
		if prim.direction != directionEither {
			return nil, fmt.Errorf("missing qualifier after direction")
		}
		return nil, fmt.Errorf("unexpected token %q", p.peek())
	}

	switch strings.ToLower(p.peek()) {
	case "host":
		prim.kind = kindHost
		p.pos++
	case "net":
		prim.kind = kindNet
		p.pos++
	case "port":
		prim.kind = kindPort
		p.pos++
	case "portrange":
		prim.kind = kindPortRange
		p.pos++
	default:
		inferredKind, ok := inferPrimitiveKind(p.peek())
		if !ok {
			return nil, fmt.Errorf("unexpected token %q", p.peek())
		}
		prim.kind = inferredKind
	}

	if isBoundary(p.peek()) {
		return nil, fmt.Errorf("missing value for %s", prim.kind)
	}

	value := p.peek()
	p.pos++
	if err := prim.parseValue(value); err != nil {
		return nil, err
	}
	return prim, nil
}

func (p *parser) tryDirection() (direction, bool) {
	switch strings.ToLower(p.peek()) {
	case "src":
		if strings.EqualFold(p.peekN(1), "or") && strings.EqualFold(p.peekN(2), "dst") {
			p.pos += 3
			return directionSrcOrDst, true
		}
		if strings.EqualFold(p.peekN(1), "and") && strings.EqualFold(p.peekN(2), "dst") {
			p.pos += 3
			return directionSrcAndDst, true
		}
		p.pos++
		return directionSrc, true
	case "dst":
		p.pos++
		return directionDst, true
	default:
		return directionEither, false
	}
}

func (p *parser) peek() string {
	if p.pos >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos]
}

func (p *parser) peekN(n int) string {
	if p.pos+n >= len(p.tokens) {
		return ""
	}
	return p.tokens[p.pos+n]
}

func (p *parser) atEnd() bool {
	return p.pos >= len(p.tokens)
}

func (p *primitive) parseValue(value string) error {
	switch p.kind {
	case kindHost:
		if mac, err := net.ParseMAC(value); err == nil {
			p.hostMAC = mac
			return p.validate()
		}
		if strings.Contains(value, "/") {
			return fmt.Errorf("invalid host address with CIDR: %s", value)
		}
		ip := net.ParseIP(value)
		if ip == nil {
			return fmt.Errorf("unsupported host value %q", value)
		}
		p.hostIP = ip
		return p.validate()
	case kindNet:
		_, ipNet, err := net.ParseCIDR(value)
		if err != nil {
			return fmt.Errorf("invalid net %q", value)
		}
		p.hostNet = ipNet
		return p.validate()
	case kindPort:
		port, err := parsePortValue(value, p.protocol)
		if err != nil {
			return err
		}
		p.port = port
		return p.validate()
	case kindPortRange:
		parts := strings.SplitN(value, "-", 2)
		if len(parts) != 2 {
			return fmt.Errorf("invalid portrange %q", value)
		}
		low, err := parseNumericPort(parts[0])
		if err != nil {
			return err
		}
		high, err := parseNumericPort(parts[1])
		if err != nil {
			return err
		}
		if low > high {
			low, high = high, low
		}
		p.portLow = low
		p.portHigh = high
		return p.validate()
	default:
		return fmt.Errorf("unsupported primitive")
	}
}

func (p primitive) validate() error {
	switch p.kind {
	case kindProtocolOnly:
		if p.direction != directionEither {
			return fmt.Errorf("direction requires host, net, port, or portrange")
		}
	case kindHost, kindNet:
		switch p.protocol {
		case protocolUnset, protocolEther, protocolIP, protocolIP6, protocolARP:
		default:
			return fmt.Errorf("address filters only support ether, ip, ip6, arp, or an unspecified protocol")
		}
		if len(p.hostMAC) > 0 {
			if p.kind == kindNet {
				return fmt.Errorf("ethernet net filters are not supported")
			}
			if p.protocol != protocolUnset && p.protocol != protocolEther {
				return fmt.Errorf("MAC address is only valid with ethernet filters")
			}
		}
		if p.protocol == protocolEther && len(p.hostMAC) == 0 {
			return fmt.Errorf("ether filters require a MAC address")
		}
	case kindPort, kindPortRange:
		switch p.protocol {
		case protocolUnset, protocolTCP, protocolUDP, protocolSCTP:
		default:
			return fmt.Errorf("port filters only support tcp, udp, sctp, or an unspecified L4 protocol")
		}
	default:
		return fmt.Errorf("unsupported filter primitive")
	}
	return nil
}

func inferPrimitiveKind(value string) (kind, bool) {
	if _, err := net.ParseMAC(value); err == nil {
		return kindHost, true
	}
	if strings.Contains(value, "/") {
		if _, _, err := net.ParseCIDR(value); err == nil {
			return kindNet, true
		}
	}
	if ip := net.ParseIP(value); ip != nil {
		return kindHost, true
	}
	return kindUnset, false
}

func parsePortValue(value string, proto protocol) (uint16, error) {
	if port, err := parseNumericPort(value); err == nil {
		return port, nil
	}

	networks := []string{"tcp", "udp"}
	switch proto {
	case protocolTCP:
		networks = []string{"tcp"}
	case protocolUDP:
		networks = []string{"udp"}
	}

	for _, network := range networks {
		port, err := net.LookupPort(network, value)
		if err == nil {
			return uint16(port), nil
		}
	}
	return 0, fmt.Errorf("unknown port %q", value)
}

func parseNumericPort(value string) (uint16, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", value)
	}
	return uint16(n), nil
}

func parseProtocol(value string) (protocol, bool) {
	switch strings.ToLower(value) {
	case "ether":
		return protocolEther, true
	case "ip":
		return protocolIP, true
	case "ip6":
		return protocolIP6, true
	case "arp":
		return protocolARP, true
	case "rarp":
		return protocolRARP, true
	case "tcp":
		return protocolTCP, true
	case "udp":
		return protocolUDP, true
	case "icmp":
		return protocolICMP, true
	case "icmp6":
		return protocolICMP6, true
	case "sctp":
		return protocolSCTP, true
	default:
		return protocolUnset, false
	}
}

func tokenize(expr string) ([]string, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, fmt.Errorf("blank filter")
	}

	var tokens []string
	var current strings.Builder
	flush := func() {
		if current.Len() == 0 {
			return
		}
		tokens = append(tokens, current.String())
		current.Reset()
	}

	for _, r := range expr {
		switch {
		case r == '(' || r == ')':
			flush()
			tokens = append(tokens, string(r))
		case r == ' ' || r == '\t' || r == '\n':
			flush()
		default:
			current.WriteRune(r)
		}
	}
	flush()

	if len(tokens) == 0 {
		return nil, fmt.Errorf("blank filter")
	}
	return tokens, nil
}

func isBoundary(token string) bool {
	switch strings.ToLower(token) {
	case "", "and", "or", ")":
		return true
	default:
		return false
	}
}

func isIPv4Value(ip net.IP, network *net.IPNet) bool {
	if ip != nil {
		return ip.To4() != nil
	}
	if network != nil {
		return network.IP.To4() != nil
	}
	return false
}

func matchDirection(dir direction, srcMatch, dstMatch bool) bool {
	switch dir {
	case directionSrc:
		return srcMatch
	case directionDst:
		return dstMatch
	case directionSrcOrDst, directionEither:
		return srcMatch || dstMatch
	case directionSrcAndDst:
		return srcMatch && dstMatch
	default:
		return false
	}
}
