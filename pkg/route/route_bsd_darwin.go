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

//go:build darwin

package route

import "golang.org/x/sys/unix"

func keepLoadedRoute(flags int) bool {
	if flags&unix.RTF_WASCLONED != 0 {
		return false
	}
	if flags&unix.RTF_IFSCOPE != 0 {
		return false
	}
	return true
}

func skipScopedRoute(flags int) bool {
	return flags&unix.RTF_LLINFO == 0 && flags&unix.RTF_IFSCOPE != 0
}

func skipClonedRouteAdd(flags int) bool {
	return flags&unix.RTF_LLINFO == 0 && flags&unix.RTF_WASCLONED != 0
}

func routeMessageFlags() int {
	return unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PRCLONING
}

func gatewayFlagsAllowed(flags int) bool {
	return flags&unix.RTF_IFSCOPE == 0
}
