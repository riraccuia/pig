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

//go:build !darwin && !linux && !windows && !freebsd

package route

import (
	"context"
	"errors"
	"net"
)

var errRoutesUnsupported = errors.New("route management not implemented for this platform")

// Stub implementation for GetAdapterIP on non-macOS platforms.
type stubManager struct{}

func newBackend() (platformBackend, error) {
	return &stubManager{}, nil
}

func (b *stubManager) loadRoutes() ([]*Route, error) {
	return nil, nil
}

func (b *stubManager) startWatch(ctx context.Context, onChange func(), routeTableV4, routeTableV6 *Table) error {
	return nil
}

func (b *stubManager) applyRoute(rt *Route) error {
	return errRoutesUnsupported
}

func (b *stubManager) deleteRoute(rt *Route) error {
	return errRoutesUnsupported
}

func (s *stubManager) close() error {
	return nil
}

func routeFromNeighbor(target net.IP) (*Route, error) {
	return nil, errors.New("not implemented")
}
