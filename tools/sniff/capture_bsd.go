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

//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package main

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/bsdbpf"
	"github.com/google/gopacket/layers"
)

type bsdCaptureHandle struct {
	handle *bsdbpf.BPFSniffer
}

func openCaptureHandle(iface string) (captureHandle, error) {
	handle, err := bsdbpf.NewBPFSniffer(iface, &bsdbpf.Options{
		ReadBufLen: defaultCaptureLength,
		Promisc:    false,
		Immediate:  true,
	})
	if err != nil {
		return nil, err
	}
	return &bsdCaptureHandle{handle: handle}, nil
}

func (h *bsdCaptureHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return h.handle.ReadPacketData()
}

func (h *bsdCaptureHandle) LinkType() layers.LinkType {
	return layers.LinkTypeEthernet
}

func (h *bsdCaptureHandle) CaptureLength() int {
	return defaultCaptureLength
}

func (h *bsdCaptureHandle) Close() error {
	return h.handle.Close()
}
