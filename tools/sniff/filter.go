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
	"gopacket/pkg/bpfexpr"

	"github.com/google/gopacket"
)

type filteredSource struct {
	source  gopacket.PacketDataSource
	matcher *bpfexpr.Matcher
	snapLen int
}

func newFilteredSource(handle captureHandle, expr string) (gopacket.PacketDataSource, error) {
	matcher, err := bpfexpr.Compile(handle.LinkType(), handle.CaptureLength(), expr)
	if err != nil {
		return nil, err
	}

	return &filteredSource{
		source:  handle,
		matcher: matcher,
		snapLen: handle.CaptureLength(),
	}, nil
}

func (s *filteredSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	for {
		data, ci, err := s.source.ReadPacketData()
		if err != nil {
			return nil, ci, err
		}

		matched, err := s.matcher.Match(limitPacket(data, s.snapLen))
		if err != nil {
			return nil, ci, err
		}
		if matched {
			return data, ci, nil
		}
	}
}

func limitPacket(data []byte, snapLen int) []byte {
	if snapLen <= 0 || len(data) <= snapLen {
		return data
	}
	return data[:snapLen]
}
