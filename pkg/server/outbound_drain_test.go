package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/riraccuia/pig/pkg/adapter"
	"github.com/riraccuia/pig/pkg/config"
	"github.com/riraccuia/pig/pkg/log"
	"github.com/riraccuia/pig/pkg/network"
	"github.com/riraccuia/pig/pkg/queue"
	"github.com/riraccuia/pig/pkg/transport"
)

// TestOutboundDrainOnClose drives Start → accept → stdio read → EOF → Close.
// The outbound queue is shrunk to 1 before Start and each stdin read is capped
// so many packets contend for that single slot; Close must drain what is still
// queued before Server.Wait returns, or the conn payload is truncated.
func TestOutboundDrainOnClose(t *testing.T) {
	const chunk = 32
	payload := bytes.Repeat([]byte("drain-"), 256) // 1536 bytes → 48 packets

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}

	a, err := adapter.NewStdioAdapterWithReader(
		&adapter.AdapterStdIOConfig{MTU: 1420},
		&limitReader{r: pr, n: chunk},
	)
	if err != nil {
		t.Fatalf("NewStdioAdapterWithReader: %v", err)
	}

	s, err := NewWithAdapter(log.NewLogger(), &config.TunnelConfig{
		Name:       "outbound-drain",
		QueueSize:  1, // small client FIFO; pairs with outbound cap below
		AcceptOnce: true,
	}, a, nil)
	if err != nil {
		t.Fatalf("NewWithAdapter: %v", err)
	}
	// Tiny server outbound queue so packets are still in-flight at Close.
	s.outbound = queue.NewFIFO[network.IPPacket](1)

	conn := newFakeConn()
	ln := newFakeListener(conn)

	if err := s.Start(context.Background(), func(context.Context) (transport.Listener, error) {
		return ln, nil
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}

	waitFor(t, "inbound queue", func() bool { return len(s.inbound) > 0 })
	waitFor(t, "client 100.64.0.2", func() bool {
		_, ok := s.clients.Load("100.64.0.2")
		return ok
	})

	// Start Wait before EOF so it is blocked before Close clears started.
	waitDone := make(chan struct{})
	go func() {
		s.Wait()
		close(waitDone)
	}()

	if _, err := pw.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if err := pw.Close(); err != nil {
		t.Fatalf("close pipe writer: %v", err)
	}

	// Adapter EOF → sigError → Close; Wait covers wg + outWg + inWg drain.
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Server.Wait")
	}

	got := collectUDPPayloads(conn.bytes())
	if !bytes.Equal(got, payload) {
		t.Fatalf("drained %d bytes, want %d", len(got), len(payload))
	}
}

func waitFor(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// limitReader caps each Read so StdioAdapter emits many small packets.
type limitReader struct {
	r io.ReadCloser
	n int
}

func (l *limitReader) Read(p []byte) (int, error) {
	if len(p) > l.n {
		p = p[:l.n]
	}
	return l.r.Read(p)
}

func (l *limitReader) Close() error { return l.r.Close() }

func (l *limitReader) SetReadDeadline(t time.Time) error {
	if d, ok := l.r.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

// collectUDPPayloads strips concatenated stdio IPv4+UDP packets down to payloads.
func collectUDPPayloads(b []byte) []byte {
	const hdr = 28 // 20 IP + 8 UDP
	var out []byte
	for len(b) >= hdr {
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if total < hdr || total > len(b) {
			break
		}
		out = append(out, b[hdr:total]...)
		b = b[total:]
	}
	return out
}

type fakeListener struct {
	addr   net.Addr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newFakeListener(c net.Conn) *fakeListener {
	ln := &fakeListener{
		addr:   fakeAddr("drain-listener"),
		conns:  make(chan net.Conn, 1),
		closed: make(chan struct{}),
	}
	ln.conns <- c
	return ln
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *fakeListener) Addr() net.Addr { return l.addr }

type fakeConn struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed chan struct{}
}

func newFakeConn() *fakeConn {
	return &fakeConn{closed: make(chan struct{})}
}

func (c *fakeConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

func (c *fakeConn) Read([]byte) (int, error) {
	<-c.closed
	return 0, io.EOF
}

func (c *fakeConn) Write(b []byte) (int, error) {
	// Slow consumer so the size-1 queues stay occupied into Close.
	time.Sleep(time.Millisecond)
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		return c.buf.Write(b)
	}
}

func (c *fakeConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func (c *fakeConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }
func (c *fakeConn) IsStreamed() bool                 { return false }
func (c *fakeConn) AcceptStream(context.Context) (transport.Stream, error) {
	return nil, net.ErrClosed
}
func (c *fakeConn) NewStream(context.Context) (transport.Stream, error) {
	return nil, net.ErrClosed
}
func (c *fakeConn) LocalAddr() net.Addr  { return fakeAddr("local") }
func (c *fakeConn) RemoteAddr() net.Addr { return fakeAddr("remote") }

type fakeAddr string

func (a fakeAddr) Network() string { return "fake" }
func (a fakeAddr) String() string  { return string(a) }
