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

package queue

import (
	"math"
	"math/bits"

	"github.com/riraccuia/pig/pkg/common"
)

func zero[T any]() T {
	var z T
	return z
}

func DrainQueue[T any](q any, fn func(val T)) {
	if queue, ok := q.(common.PacketQueue); ok {
		for {
			select {
			case pkt, ok := <-queue:
				if !ok {
					return
				}
				t, ok := pkt.(T)
				if !ok {
					return
				}
				fn(t)
			default:
				return
			}
		}
	}
	if fifo, ok := q.(*FIFO[T]); ok {
		pkts, empty, _ := fifo.TryPopAll()
		if empty {
			return
		}
		for _, pkt := range pkts {
			fn(pkt)
		}
	}
}

func IsPowerOfTwo(n int) bool {
	return n > 0 && (n&(n-1)) == 0
}

func getNearestPowerOfTwo(n int) int {
	if n < 0 {
		return 1
	}
	v := uint(n)
	if v <= 1 {
		return 1
	}
	upper := uint(1) << bits.Len(v-1)
	lower := upper >> 1

	r := lower
	if (v - lower) >= (upper - v) {
		r = upper
	}

	if r > math.MaxInt {
		return int(lower)
	}
	return int(r)
}
