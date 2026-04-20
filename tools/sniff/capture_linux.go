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

//go:build linux

package main

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

type linuxCaptureHandle struct {
	handle *pcapgo.EthernetHandle
}

func openCaptureHandle(iface string) (captureHandle, error) {
	handle, err := pcapgo.NewEthernetHandle(iface)
	if err != nil {
		return nil, err
	}
	if err := handle.SetCaptureLength(defaultCaptureLength); err != nil {
		handle.Close()
		return nil, err
	}
	return &linuxCaptureHandle{handle: handle}, nil
}

func (h *linuxCaptureHandle) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	return h.handle.ReadPacketData()
}

func (h *linuxCaptureHandle) LinkType() layers.LinkType {
	return layers.LinkTypeEthernet
}

func (h *linuxCaptureHandle) CaptureLength() int {
	return defaultCaptureLength
}

func (h *linuxCaptureHandle) Close() error {
	h.handle.Close()
	return nil
}
