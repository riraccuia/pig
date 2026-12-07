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

package quicgo

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/riraccuia/pig/pkg/common"
	"github.com/riraccuia/pig/pkg/config"
	"github.com/riraccuia/pig/pkg/transport"
)

type QuicConn struct {
	conn *quic.Conn
}

type QuicStream struct {
	*quic.Stream
}

func (c QuicConn) String() string {
	quicState := c.conn.ConnectionState()
	tlsState := quicState.TLS
	if !tlsState.HandshakeComplete {
		return fmt.Sprintf("proto=%s | handshake not completed", config.TransportQUIC)
	}
	quicVersion := quicState.Version.String()
	gsoEnabled := quicState.GSO
	sigInfo := ""
	if len(tlsState.PeerCertificates) > 0 {
		leafCert := tlsState.PeerCertificates[0]
		sigInfo = fmt.Sprintf(",sig_alg=%s", leafCert.SignatureAlgorithm)
	}
	return fmt.Sprintf("proto=%s | quic=%s,gso=%v | tls=%s,cipher=%s,curve=%s%s",
		config.TransportQUIC,
		quicVersion,
		gsoEnabled,
		tls.VersionName(tlsState.Version),
		tls.CipherSuiteName(tlsState.CipherSuite),
		tlsState.CurveID.String(),
		sigInfo,
	)
}

func (s *QuicStream) Flush() error {
	// quic-go handles flushing internally
	return nil
}

func NewQuicConn(conn *quic.Conn) *QuicConn {
	return &QuicConn{conn: conn}
}

func (c *QuicConn) IsStreamed() bool {
	return true
}

// Read reads a datagram from the quic connection.
// It requires datagrams to be enabled explicitly.
func (c *QuicConn) Read(b []byte) (n int, err error) {
	//return 0, transport.ErrNotImplemented
	datagram, err := c.conn.ReceiveDatagram(context.Background())
	if err != nil {
		return 0, err
	}
	copy(b, datagram)
	return len(datagram), nil
}

// Write writes a datagram to the quic connection.
// It requires datagrams to be enabled explicitly.
func (c *QuicConn) Write(b []byte) (n int, err error) {
	//return 0, transport.ErrNotImplemented
	err = c.conn.SendDatagram(b)
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *QuicConn) AcceptStream(ctx context.Context) (transport.Stream, error) {
	stream, err := c.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &QuicStream{Stream: stream}, nil
}

func (c *QuicConn) NewStream(ctx context.Context) (transport.Stream, error) {
	if common.IsContextDone(ctx) {
		return nil, ctx.Err()
	}
	stream, err := c.conn.OpenStream()
	if err != nil {
		return nil, err
	}
	return &QuicStream{Stream: stream}, nil
}

func (c *QuicConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *QuicConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *QuicConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *QuicConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *QuicConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func (c *QuicConn) Close() error {
	return c.conn.CloseWithError(0, "normal closure")
}
