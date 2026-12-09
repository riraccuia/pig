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
	"sync"
	"testing"
)

/*
The intent of the below benchmarks is not to compare the FIFO performance with channels or other queues, but rather to measure
the throughput of the FIFO implementation while still looking at a baseline from a standard queue like a go channel, even though
it's not a fair comparison (batch vs single item drain).
*/

func BenchmarkFIFOParallel(b *testing.B) {
	const (
		queueLen = 256
		items    = 1_000_000
	)

	b.ReportAllocs()
	for b.Loop() {
		q := NewFIFO[int](queueLen)
		var wg sync.WaitGroup
		wg.Go(func() {
			for i := range items {
				_ = q.Push(i + 1)
			}
			q.Close()
		})

		wg.Go(func() {
			for {
				v, closed := q.PopAll()
				if len(v) == 0 && closed {
					return
				}
			}
		})

		wg.Wait()
	}
}

func BenchmarkChanParallel(b *testing.B) {
	const (
		queueLen = 256
		items    = 1_000_000
	)

	b.ReportAllocs()
	for b.Loop() {
		ch := make(chan int, queueLen)
		var wg sync.WaitGroup

		wg.Go(func() {
			for i := range items {
				ch <- i + 1
			}
			close(ch)
		})

		wg.Go(func() {
			for range ch {
			}
		})

		wg.Wait()
	}
}
