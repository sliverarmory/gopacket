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

package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Supported datalink types
const (
	DLT_EN10MB    = 1   // Ethernet
	DLT_LINUX_SLL = 113 // Linux cooked capture
)

// Connection represents a TCP connection between two peers
type Connection struct {
	SrcIP   string
	SrcPort uint16
	DstIP   string
	DstPort uint16
}

// Key returns a unique key for this connection (order-independent)
func (c Connection) Key() string {
	// Normalize so that the same connection in either direction has the same key
	if c.SrcIP < c.DstIP || (c.SrcIP == c.DstIP && c.SrcPort < c.DstPort) {
		return fmt.Sprintf("%s:%d-%s:%d", c.SrcIP, c.SrcPort, c.DstIP, c.DstPort)
	}
	return fmt.Sprintf("%s:%d-%s:%d", c.DstIP, c.DstPort, c.SrcIP, c.SrcPort)
}

// Filename returns the output filename for this connection
func (c Connection) Filename() string {
	return fmt.Sprintf("%s.%d-%s.%d.pcap", c.SrcIP, c.SrcPort, c.DstIP, c.DstPort)
}

// ConnectionWriter holds the file and writer for a connection
type ConnectionWriter struct {
	file   *os.File
	writer *pcapgo.Writer
}

type captureReader interface {
	gopacket.PacketDataSource
	LinkType() layers.LinkType
	SnapLen() uint32
	Close() error
}

type pcapReader struct {
	file   *os.File
	reader *pcapgo.Reader
}

func (r *pcapReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return r.reader.ReadPacketData()
}

func (r *pcapReader) LinkType() layers.LinkType {
	return r.reader.LinkType()
}

func (r *pcapReader) SnapLen() uint32 {
	return r.reader.Snaplen()
}

func (r *pcapReader) Close() error {
	return r.file.Close()
}

type pcapNGReader struct {
	file    *os.File
	reader  *pcapgo.NgReader
	snapLen uint32
}

func (r *pcapNGReader) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return r.reader.ReadPacketData()
}

func (r *pcapNGReader) LinkType() layers.LinkType {
	return r.reader.LinkType()
}

func (r *pcapNGReader) SnapLen() uint32 {
	return r.snapLen
}

func (r *pcapNGReader) Close() error {
	return r.file.Close()
}

func main() {
	fmt.Println("gopacket v0.1.0-beta - Copyright 2026 Google LLC")
	fmt.Println()
	fmt.Println("[!] This tool is deprecated and may be removed in future versions.")
	fmt.Println()

	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Pcap dump splitter - splits a pcap file by TCP connections\n\n")
		fmt.Fprintf(os.Stderr, "Usage: %s <filename>\n", os.Args[0])
		os.Exit(1)
	}

	filename := os.Args[1]

	if err := splitPcap(filename); err != nil {
		fmt.Fprintf(os.Stderr, "[-] Error: %v\n", err)
		os.Exit(1)
	}
}

func splitPcap(filename string) error {
	handle, err := openCaptureReader(filename)
	if err != nil {
		return err
	}
	defer handle.Close()

	linkType := handle.LinkType()
	fmt.Printf("Reading from %s: linktype=%d (%s)\n", filename, linkType, linkType.String())

	// Validate supported datalink types
	switch int(linkType) {
	case DLT_EN10MB:
		// Ethernet - supported
	case DLT_LINUX_SLL:
		// Linux cooked capture - supported
	default:
		return fmt.Errorf("datalink type not supported: %d (%s)", linkType, linkType.String())
	}

	// Map to track connections and their writers
	connections := make(map[string]*ConnectionWriter)
	defer func() {
		// Close all connection files
		for _, cw := range connections {
			cw.file.Close()
		}
	}()

	// Get snapshot length for writers.
	snapLen := handle.SnapLen()
	if snapLen == 0 {
		snapLen = 65535
	}

	// Process packets
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		// Get IP layer
		ipLayer := packet.Layer(layers.LayerTypeIPv4)
		if ipLayer == nil {
			continue
		}
		ip, _ := ipLayer.(*layers.IPv4)

		// Get TCP layer
		tcpLayer := packet.Layer(layers.LayerTypeTCP)
		if tcpLayer == nil {
			continue
		}
		tcp, _ := tcpLayer.(*layers.TCP)

		// Build connection info
		conn := Connection{
			SrcIP:   ip.SrcIP.String(),
			SrcPort: uint16(tcp.SrcPort),
			DstIP:   ip.DstIP.String(),
			DstPort: uint16(tcp.DstPort),
		}

		key := conn.Key()

		// Create writer if this is a new connection
		if _, exists := connections[key]; !exists {
			fn := conn.Filename()
			fmt.Printf("Found a new connection, storing into: %s\n", fn)

			file, err := os.Create(fn)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Can't write packet to: %s (%v)\n", fn, err)
				continue
			}

			writer := pcapgo.NewWriter(file)
			if err := writer.WriteFileHeader(uint32(snapLen), linkType); err != nil {
				file.Close()
				fmt.Fprintf(os.Stderr, "Can't write pcap header to: %s (%v)\n", fn, err)
				continue
			}

			connections[key] = &ConnectionWriter{
				file:   file,
				writer: writer,
			}
		}

		// Write packet to the appropriate file
		cw := connections[key]
		ci := packet.Metadata().CaptureInfo
		if err := cw.writer.WritePacket(ci, packet.Data()); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing packet: %v\n", err)
		}
	}

	fmt.Printf("\n[*] Split into %d connection files\n", len(connections))
	return nil
}

func openCaptureReader(filename string) (captureReader, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to open capture file: %v", err)
	}

	reader, err := pcapgo.NewReader(file)
	if err == nil {
		return &pcapReader{file: file, reader: reader}, nil
	}

	if closeErr := file.Close(); closeErr != nil {
		return nil, fmt.Errorf("failed to close capture file after pcap parse error: %v", closeErr)
	}

	file, err = os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to reopen capture file: %v", err)
	}

	ngReader, ngErr := pcapgo.NewNgReader(file, pcapgo.DefaultNgReaderOptions)
	if ngErr == nil {
		snapLen := uint32(65535)
		if ngReader.NInterfaces() > 0 {
			iface, ifaceErr := ngReader.Interface(0)
			if ifaceErr == nil && iface.SnapLength != 0 {
				snapLen = iface.SnapLength
			}
		}
		return &pcapNGReader{file: file, reader: ngReader, snapLen: snapLen}, nil
	}

	if closeErr := file.Close(); closeErr != nil {
		return nil, fmt.Errorf("failed to close capture file after pcapng parse error: %v", closeErr)
	}

	return nil, fmt.Errorf("failed to parse capture file as pcap (%v) or pcapng (%v)", normalizeEOF(err), normalizeEOF(ngErr))
}

func normalizeEOF(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
