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

package ice

import (
	"context"
	"fmt"
	"math/rand"
	"net"

	"github.com/riraccuia/pig/pkg/common"
	"github.com/riraccuia/pig/pkg/ice/message"
	"github.com/riraccuia/pig/pkg/transport"
)

func CandidateFrom(foundation, network string, cType message.ICECandidateType, componentID int, candidateIP net.IP, candidatePort int) message.ICECandidate {
	cPriority := candidatePriority(network, cType, componentID, 0)
	return message.ICECandidate{
		Foundation:  foundation,
		ComponentID: componentID,
		Priority:    cPriority,
		Protocol:    network,
		Address:     candidateIP.String(),
		Port:        candidatePort,
		Type:        cType,
	}
}

func candidatePriority(network string, cType message.ICECandidateType, componentID int, interfaceWeight uint16) uint32 {
	typePref := typePreference(cType)
	localPref := uint16(interfaceWeight<<8) | protoWeight(network)
	component := uint32(256 - componentID)
	return (uint32(typePref) << 24) | (uint32(localPref) << 8) | component
}

func typePreference(cType message.ICECandidateType) uint8 {
	switch cType {
	case message.ICECandidateTypeHost:
		return 126
	case message.ICECandidateTypeSrflx:
		return 100
	default:
		return 0
	}
}

func protoWeight(network string) uint16 {
	switch network {
	case "udp":
		return 200
	case "tcp":
		return 100
	default:
		return 0
	}
}

type localCandidateKey struct {
	network     string
	componentID int
	ip          string
}

type localCandidateInfo struct {
	port     int
	priority uint32
}

func makeLocalCandidateKey(tr transport.ICEProtocolDefinition, ip net.IP) localCandidateKey {
	return localCandidateKey{
		network:     tr.Network,
		componentID: tr.ComponentID,
		ip:          ip.String(),
	}
}

func (pc *PathFinder) buildLocalCandidates(localEndpoints []LocalEndpoint, listenPort uint16, protos []transport.ICEProtocolDefinition) ([]message.ICECandidate, map[localCandidateKey]localCandidateInfo) {
	var candidates []message.ICECandidate
	localInfo := make(map[localCandidateKey]localCandidateInfo)

	for _, tr := range protos {
		port := int(listenPort)
		if port == 0 {
			port = randomPort()
		}
		for _, localEndpoint := range localEndpoints {
			if tr.Network == transport.ICEProtocolTLSInICMP.Network && localEndpoint.IP.To4() == nil {
				// skip IPv6 addresses for TLS-in-ICMP
				continue
			}
			foundation := message.GenerateFoundation(message.ICECandidateTypeHost, tr.Network, localEndpoint.IP.String())
			candidate := CandidateFrom(foundation, tr.Network, message.ICECandidateTypeHost, tr.ComponentID, localEndpoint.IP, port)
			key := makeLocalCandidateKey(tr, localEndpoint.IP)
			localInfo[key] = localCandidateInfo{
				port:     port,
				priority: candidate.Priority,
			}
			candidates = append(candidates, candidate)
		}
	}
	return candidates, localInfo
}

func (pc *PathFinder) buildReflexiveCandidates(ctx context.Context, localEndpoints []LocalEndpoint, localInfo map[localCandidateKey]localCandidateInfo, protos []transport.ICEProtocolDefinition) []message.ICECandidate {
	type ipPort struct {
		ip   net.IP
		port int
	}
	var (
		candidates  []message.ICECandidate
		mappedAddrs = make(map[string]ipPort)
		emitted     = make(map[string]struct{})
	)

	for _, tr := range protos {
		for _, localEndpoint := range localEndpoints {
			if common.IsContextDone(ctx) {
				return candidates
			}
			if tr.Network == transport.ICEProtocolTLSInICMP.Network && localEndpoint.IP.To4() == nil {
				// skip IPv6 addresses for TLS-in-ICMP
				continue
			}
			info, ok := localInfo[makeLocalCandidateKey(tr, localEndpoint.IP)]
			if !ok {
				continue
			}
			family := getFamilyForIP(localEndpoint.IP)
			mappingKey := fmt.Sprintf("%d:%s:%d", family, tr.Network, info.port)
			mapped, ok := mappedAddrs[mappingKey]
			if !ok {
				pc.opts.Logger.Tracef("ICE: performing STUN query for %d:%s:%s:%d", family, tr.Network, localEndpoint.IP.String(), info.port)
				result, err := pc.stunClient.QueryFromLocalAddr(ctx, AddressFrom(tr.Network, localEndpoint.IP, info.port))
				if err != nil {
					pc.opts.Logger.Errorf("ICE: STUN query failed: %v", err)
					continue
				}
				pc.opts.Logger.Tracef("ICE: STUN query successful | %d:%s:%s:%d -> %s:%d", family, tr.Network, localEndpoint.IP.String(), info.port, result.IP.String(), result.Port)
				mapped = ipPort{ip: result.IP, port: result.Port}
				mappedAddrs[mappingKey] = mapped
			}
			// One srflx per component for this mapping (ws and tls share the STUN result).
			emitKey := fmt.Sprintf("%s:%d", mappingKey, tr.ComponentID)
			if _, ok := emitted[emitKey]; ok {
				continue
			}
			emitted[emitKey] = struct{}{}
			foundation := message.GenerateFoundation(message.ICECandidateTypeSrflx, tr.Network, localEndpoint.IP.String())
			candidates = append(candidates, CandidateFrom(foundation, tr.Network, message.ICECandidateTypeSrflx, tr.ComponentID, mapped.ip, mapped.port))
		}
	}

	return candidates
}

func randomPort() int {
	return rand.Intn(65535-1024) + 1024
}
