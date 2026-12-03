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

package server

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/riraccuia/pig/pkg/adapter"
	"github.com/riraccuia/pig/pkg/common"
	"github.com/riraccuia/pig/pkg/config"
	"github.com/riraccuia/pig/pkg/network"
	"github.com/riraccuia/pig/pkg/queue"
	"github.com/riraccuia/pig/pkg/transport"
)

// Server represents a tunnel server that handles multiple client connections.
type Server struct {
	logger          common.Logger
	config          *config.TunnelConfig
	adapter         common.TunnelAdapter
	listener        transport.Listener
	clients         sync.Map
	sigError        chan error
	ipPool, ipPool6 *IPPool
	bufferPool      common.BufferPool
	inbound         []*queue.FIFO[network.IPPacket]
	outbound        *queue.FIFO[network.IPPacket]
	authenticator   common.Authenticator
	_next_queue_id  atomic.Uint64
	started, closed atomic.Bool
	cancel          context.CancelFunc
	wg, outWg, inWg sync.WaitGroup
	readerOnce      sync.Once // ensures that the adapter reader routine is started only once
	acceptOnce      bool
}

// New creates a new Server instance with its own TUN adapter.
func New(logger common.Logger, adapterCfg *config.AdapterConfig, tunnelCfg *config.TunnelConfig, authenticator common.Authenticator) (*Server, error) {
	a, err := adapter.NewAdapter(logger, adapter.AdapterType(adapterCfg.AdapterType), adapterCfg.ToAdapterConfig())
	if err != nil {
		return nil, fmt.Errorf("failed to create adapter: %w", err)
	}
	return NewWithAdapter(logger, tunnelCfg, a, authenticator)
}

// NewWithAdapter creates a new Server instance with a caller-supplied adapter.
func NewWithAdapter(logger common.Logger, tunnelCfg *config.TunnelConfig, adapter common.TunnelAdapter, authenticator common.Authenticator) (*Server, error) {
	logger.Infof("%s | Creating server with adapter %s, IP: %s, MTU %d", tunnelCfg.Name, adapter.Name(), adapter.IP(), adapter.MTU())
	queueSize := tunnelCfg.QueueSize
	if queueSize <= 0 {
		queueSize = config.DefaultQueueSize
	}
	s := &Server{
		logger:        logger,
		config:        tunnelCfg,
		adapter:       adapter,
		sigError:      make(chan error),
		outbound:      queue.NewFIFO[network.IPPacket](queueSize),
		bufferPool:    common.DefaultBufferPool,
		authenticator: authenticator,
		acceptOnce:    tunnelCfg.AcceptOnce,
	}
	s.buildIPPool(adapter)
	return s, nil
}

func (s *Server) Start(ctx context.Context, listenFunc func(ctx context.Context) (transport.Listener, error)) error {
	if !s.started.CompareAndSwap(false, true) {
		return fmt.Errorf("server already started")
	}

	ctx, cancel := context.WithCancel(ctx)
	s.cancel = cancel

	s.logger.Info("Starting server")

	listener, err := listenFunc(ctx)
	if err != nil {
		return fmt.Errorf("failed to create listener: %w", err)
	}
	s.listener = listener

	listenAddr := "*"
	if s.listener.Addr() != nil {
		listenAddr = s.listener.Addr().String()
	}

	s.logger.Infof("Listening on %s", listenAddr)

	// acceptClients will start the adapter reader routine as soon as the first client is accepted
	s.wg.Go(func() { s.acceptClients(ctx) })
	s.processInbound() // creates inbound FIFOs synchronously, then starts writers on inWg
	s.outWg.Go(func() { s.processOutbound(ctx) })

	go func() {
		select {
		case <-ctx.Done():
			s.logger.Info("Server context done, closing")
		case err := <-s.sigError:
			s.logger.Errorf("Server error: %v", err)
		}
		s.Close()
	}()

	return nil
}

func (s *Server) acceptClients(ctx context.Context) {
	for {
		if common.IsContextDone(ctx) {
			return
		}

		_co, err := s.listener.Accept()
		if err != nil {
			return
		}
		var (
			conn transport.Conn
			ok   bool
		)
		if conn, ok = _co.(transport.Conn); !ok {
			s.logger.Errorf("accepted connection is not a transport.Conn: %v", _co)
			_co.Close()
			continue
		}
		if err := s.performAuthentication(ctx, conn); err != nil {
			conn.Close()
			continue
		}
		if !s.handleNewClient(ctx, conn) {
			continue
		}
		s.readerOnce.Do(func() {
			// start reading from the adapter as soon as the first client is accepted
			s.wg.Go(func() { s.readFromAdapter(ctx) })
		})
		if s.acceptOnce {
			// stop accepting new clients
			return
		}
	}
}

func (s *Server) Name() string {
	return s.config.Name
}

func (s *Server) Config() *config.TunnelConfig {
	return s.config
}

// GetAdapter returns the adapter.
func (s *Server) GetAdapter() common.TunnelAdapter {
	return s.adapter
}

func (s *Server) Close() error {
	if !s.started.CompareAndSwap(true, false) {
		return fmt.Errorf("server already closed")
	}

	// stop producing outbound packets
	if dl, ok := s.adapter.(transport.DeadLiner); ok {
		dl.SetDeadline(time.Now())
	}

	// close the server outbound queue and wait for the last
	// packets to be processed
	s.outbound.Close()
	s.outWg.Wait()

	// Close all client connections
	s.clients.Range(func(key any, value any) bool {
		if client, ok := value.(*ClientTunnel); ok {
			// close the outbound queue and wait for the last
			// packets to be processed
			client.outbound.Close()
			client.outWg.Wait()
			// close all streams (if any) and the connection
			client.streams.CloseAll()
			client.conn.Close()
			// release the IP addresses
			s.ReleaseIP(client.sourceIP)
			s.ReleaseIP6(client.sourceIP6)
		}
		return true
	})

	// Clear the clients map
	s.clients.Clear()

	// close inbound queues and wait for adapter writers to finish
	for _, pq := range s.inbound {
		pq.Close()
	}
	s.inWg.Wait()

	if s.listener != nil {
		s.listener.Close()
	}

	s.cancel()
	s.wg.Wait()
	return nil
}

func (s *Server) Wait() {
	if !s.started.Load() {
		return
	}
	s.wg.Wait()
	s.outWg.Wait()
	s.inWg.Wait()
}

func (s *Server) buildIPPool(adapter common.TunnelAdapter) {
	ipNet := adapter.IPNet()
	if ipNet != nil {
		s.logger.Infof("Building IP pool for IPv4 network: %s", ipNet.String())
		s.ipPool = newIPPool(ipNet)
		s.ipPool.SetUsed(adapter.IP())
	}
	ipNet6 := adapter.IPNet6()
	if ipNet6 != nil {
		s.logger.Infof("Building IP pool for IPv6 network: %s", ipNet6.String())
		s.ipPool6 = newIPPool(ipNet6)
		s.ipPool6.SetUsed(adapter.IP6())
	}
}

func (s *Server) AllocateIP() (net.IP, error) {
	return s.ipPool.Allocate()
}

func (s *Server) AllocateIP6() (net.IP, error) {
	if s.ipPool6 == nil {
		return nil, nil
	}
	return s.ipPool6.Allocate()
}

func (s *Server) ReleaseIP(ip net.IP) {
	s.ipPool.Release(ip)
}

func (s *Server) ReleaseIP6(ip net.IP) {
	if s.ipPool6 == nil {
		return
	}
	s.ipPool6.Release(ip)
}
