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

//go:build !linux

package server

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/riraccuia/pig/pkg/common"
	"github.com/riraccuia/pig/pkg/config"
	"github.com/riraccuia/pig/pkg/network"
	"github.com/riraccuia/pig/pkg/queue"
)

func (s *Server) readFromAdapter(ctx context.Context) {
	bufferSize := s.adapter.BlockSize()

	for {
		if common.IsContextDone(ctx) {
			return
		}
		buffer := s.bufferPool.GetBuffer(bufferSize)
		n, err := s.adapter.Read(buffer)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = fmt.Errorf("adapter %s closed (%w)", s.adapter.Name(), err)
			}
			select {
			case s.sigError <- err: // ← wakes Start()'s watcher → s.Close()
			default:
			}
			s.bufferPool.PutBuffer(buffer)
			return
		}

		var pkt network.IPPacket
		switch network.IPv4Packet(buffer[:n]).Version() {
		case 4:
			pkt = network.IPv4Packet(buffer[:n])
		case 6:
			pkt = network.IPv6Packet(buffer[:n])
		}

		err = s.outbound.Push(pkt)
		if err != nil {
			s.logger.Debugf("failed to push packet from adapter to outbound queue, dropping packet: %v", err)
			s.bufferPool.PutBuffer(buffer)
			continue
		}
		/*select {
		case s.outbound <- pkt:
		default:
			s.logger.Debug("failed to push packet from adapter to outbound queue, dropping packet")
			s.bufferPool.PutBuffer(buffer)
		}*/
	}
}

func (s *Server) processInbound() {
	queueSize := s.config.QueueSize
	if queueSize <= 0 {
		queueSize = config.DefaultQueueSize
	}
	pq := queue.NewFIFO[network.IPPacket](queueSize)
	s.inbound = append(s.inbound, pq)
	s.inWg.Go(func() { s.processInboundQueue(s.adapter, pq) })
}

func (s *Server) getInboundPktQueue() *queue.FIFO[network.IPPacket] {
	return s.inbound[0]
}

func (s *Server) processInboundQueue(q io.Writer, pq *queue.FIFO[network.IPPacket]) {
	for {
		pkts, empty, closed := pq.TryPopAll()
		if empty && closed {
			return
		}
		if empty {
			pkts = pq.PopAll()
		}
		if pkts == nil {
			return
		}
		for _, pkt := range pkts {
			totalLen := pkt.TotalLength()
			if totalLen > 0 && totalLen <= len(pkt.Bytes()[:totalLen]) {
				_, err := q.Write(pkt.Bytes()[:totalLen])
				s.bufferPool.PutBuffer(pkt.Bytes())
				if err != nil {
					s.logger.Debugf("failed to write packet to adapter queue: %v", err)
					continue
				}
			} else {
				s.bufferPool.PutBuffer(pkt.Bytes())
			}
		}
	}
}

func (s *Server) processOutbound(ctx context.Context) {
	for {
		pkts, empty, closed := s.outbound.TryPopAll()
		if empty && closed {
			return
		}
		if empty {
			pkts = s.outbound.PopAll()
		}
		if pkts == nil {
			return
		}
		for _, pkt := range pkts {
			_client, ok := s.clients.Load(pkt.DestinationIP().String())
			if !ok {
				s.bufferPool.PutBuffer(pkt.Bytes())
				continue
			}
			client := _client.(*ClientTunnel)

			err := client.outbound.Push(pkt)
			if err == queue.ErrWREDDropped || err == queue.ErrDropped {
				client.dropLogger.Incr(1, uint64(pkt.TotalLength()))
				s.bufferPool.PutBuffer(pkt.Bytes())
				continue
			}
			if err != nil {
				s.bufferPool.PutBuffer(pkt.Bytes())
				continue
			}
		}
	}
}
