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
	"testing"
)

func TestGetNearestPowerOfTwo(t *testing.T) {
	maxFitting := 1 << (bits.UintSize - 2) // largest power of two that fits in int

	cases := []struct {
		in, want int
	}{
		{-1, 1},
		{0, 1},
		{1, 1},
		{2, 2},
		{3, 4}, // equidistant → round up
		{4, 4},
		{5, 4}, // closer to 4 than 8
		{6, 8}, // equidistant → round up
		{7, 8},
		{8, 8},
		{9, 8},
		{12, 16}, // equidistant → round up
		{24, 32}, // equidistant → round up
		{25, 32},
		{255, 256},
		{256, 256},
		{257, 256},
		{1000, 1024},
		{math.MaxInt, maxFitting}, // upper would be 1<<(UintSize-1); clamp to lower
	}

	for _, tc := range cases {
		got := getNearestPowerOfTwo(tc.in)
		if got != tc.want {
			t.Errorf("getNearestPowerOfTwo(%d) = %d, want %d", tc.in, got, tc.want)
		}
		if got <= 0 || !IsPowerOfTwo(got) {
			t.Errorf("getNearestPowerOfTwo(%d) = %d, not a positive power of two", tc.in, got)
		}
	}
}
