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

package transport

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// DefaultTimeout is the default connect timeout in seconds.
const DefaultTimeout = 30

// Dial connects to the address on the named network using Go's net.Dialer.
// The address must be in "host:port" format.
func Dial(network, address string) (net.Conn, error) {
	return DialTimeout(network, address, DefaultTimeout)
}

// DialTimeout connects using Go's net.Dialer with the given timeout in seconds.
func DialTimeout(network, address string, timeoutSec int) (net.Conn, error) {
	if _, _, err := splitHostPort(address); err != nil {
		return nil, err
	}

	dialer := net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}
	conn, err := dialer.Dial(network, address)
	if err != nil {
		return nil, fmt.Errorf("connect failed for %s: %w", address, err)
	}
	return conn, nil
}

// DialTLS connects then wraps the connection in TLS.
func DialTLS(network, address string, config *tls.Config) (*tls.Conn, error) {
	host, _, err := splitHostPort(address)
	if err != nil {
		return nil, err
	}

	cfg := config
	if cfg == nil {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg = cfg.Clone()
		cfg.ServerName = host
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: time.Duration(DefaultTimeout) * time.Second},
		Config:    cfg,
	}
	conn, err := dialer.Dial(network, address)
	if err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("unexpected TLS connection type %T", conn)
	}
	return tlsConn, nil
}

// Dialer provides a way to establish connections.
type Dialer struct {
	TimeoutSec int
}

// Dial establishes a TCP connection to the specified address.
func (d *Dialer) Dial(network, address string) (net.Conn, error) {
	timeout := d.TimeoutSec
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	return DialTimeout(network, address, timeout)
}

func splitHostPort(address string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(address)
	if err != nil {
		if !strings.Contains(address, ":") {
			return address, "", fmt.Errorf("missing port in address: %s", address)
		}
		return "", "", fmt.Errorf("invalid address %q: %w", address, err)
	}
	return host, port, nil
}
