// Copyright 2026 Riccardo Raccuia
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dtls

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"

	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/riraccuia/pig/pkg/config"
	"github.com/riraccuia/pig/pkg/network"
	"github.com/riraccuia/pig/pkg/transport"
)

// DTLSConn wraps a DTLS connection to implement the transport.Conn interface.
type DTLSConn struct {
	*dtls.Conn
}

// NewDTLSConn creates a new DTLS connection wrapper.
func NewDTLSConn(dtlsConn *dtls.Conn) *DTLSConn {
	return &DTLSConn{Conn: dtlsConn}
}

func (c DTLSConn) String() string {
	dtlsState, ok := c.ConnectionState()
	if !ok {
		return fmt.Sprintf("proto=%s | state not available", config.TransportDTLS)
	}
	dtlsVersion := ""
	switch dtlsState.NegotiatedVersion() {
	case protocol.Version1_0:
		dtlsVersion = "1.0"
	case protocol.Version1_2:
		dtlsVersion = "1.2"
	case protocol.Version1_3:
		dtlsVersion = "1.3"
	default:
		dtlsVersion = "unknown"
	}
	sigInfo := ""
	if len(dtlsState.PeerCertificates) > 0 {
		if leafCert, err := x509.ParseCertificate(dtlsState.PeerCertificates[0]); err == nil {
			sigInfo = fmt.Sprintf(",sig_alg=%s", leafCert.SignatureAlgorithm)
		}
	}
	return fmt.Sprintf("proto=%s | dtls=%s,cipher=%s%s",
		config.TransportDTLS,
		dtlsVersion,
		dtlsState.CipherSuiteID.String(),
		sigInfo,
	)
}

// Implement transport.Conn interface methods.
func (c *DTLSConn) IsStreamed() bool {
	return false
}

// AtomicPacketWrites reports that each Write must carry one IP packet.
func (c *DTLSConn) AtomicPacketWrites() bool { return true }

func (c *DTLSConn) AcceptStream(ctx context.Context) (transport.Stream, error) {
	return nil, transport.ErrNotImplemented
}

func (c *DTLSConn) NewStream(ctx context.Context) (transport.Stream, error) {
	return nil, transport.ErrNotImplemented
}

func (c *DTLSConn) Flush() {
	// DTLS connections don't need explicit flushing.
}

// Dial establishes a DTLS connection to the given address.
func Dial(ctx context.Context, networkStr string, laddr *net.UDPAddr, address *net.UDPAddr, dtlsOpts ...dtls.ClientOption) (*dtls.Conn, error) {
	udpConn, err := network.DialUDPContext(ctx, networkStr, laddr, address)
	if err != nil {
		return nil, fmt.Errorf("failed to dial UDP: %w", err)
	}
	conn := network.ConnectedUdpToPacketConn(udpConn)
	return DialConn(ctx, conn, dtlsOpts...)
}

// DialConn establishes a DTLS connection using an existing UDP connection.
func DialConn(ctx context.Context, conn net.Conn, dtlsOpts ...dtls.ClientOption) (*dtls.Conn, error) {
	// Use the existing connection to establish DTLS
	dtlsConn, err := dtls.Client(conn.(net.PacketConn), conn.RemoteAddr(), dtlsOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to establish DTLS connection: %w", err)
	}
	return dtlsConn, nil
}
