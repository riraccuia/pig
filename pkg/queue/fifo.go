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
	"errors"
	"sync"

	"github.com/riraccuia/pig/pkg/queue/wred"
)

var (
	ErrDropped     = errors.New("dropped")
	ErrWREDDropped = errors.New("wred dropped")
	ErrClosed      = errors.New("closed")
)

// FIFO supports MPSC (Multiple Producer Single Consumer) and SPMC (Single Producer Single Consumer) operations.
type FIFO[T any] struct {
	sync.Mutex
	rcond   *sync.Cond
	wcond   *sync.Cond
	queue   []T
	length  int
	elems   int
	rCursor int
	wCursor int
	wred    *wred.WRED
	closed  bool
}

func NewFIFO[T any](length int) *FIFO[T] {
	if !IsPowerOfTwo(length) {
		length = getNearestPowerOfTwo(length)
	}
	f := &FIFO[T]{
		queue:   make([]T, length),
		length:  length,
		rCursor: 0,
		wCursor: 0,
	}
	f.rcond = sync.NewCond(&f.Mutex)
	f.wcond = sync.NewCond(&f.Mutex)
	return f
}

func (f *FIFO[T]) WithWRED(factor, dropProbability, minThPercent, maxThPercent float64) *FIFO[T] {
	var err error
	f.wred, err = wred.NewWRED(f.length, factor, dropProbability, minThPercent, maxThPercent)
	if err != nil {
		panic(err)
	}
	return f
}

func (f *FIFO[T]) Push(item T) error {
	f.Lock()
	err := f.push(item)
	f.Unlock()
	return err
}

func (f *FIFO[T]) push(item T) error {
	if f.closed {
		return ErrClosed
	}
	for f.elems == f.length {
		f.wcond.Wait()
		if f.closed {
			return ErrClosed
		}
		// tail drop
		//return ErrDropped
	}
	if f.wred != nil {
		f.wred.Update(float64(f.elems))
		if f.wred.IsDrop() {
			return ErrWREDDropped
		}
	}
	f.queue[f.wCursor] = item
	f.wCursor = f.wrapIndex(f.wCursor + 1)
	prevElems := f.elems
	f.elems++
	if prevElems > 0 {
		return nil
	}
	f.rcond.Signal()
	return nil
}

func (f *FIFO[T]) Pop() (val T, closed bool) {
	f.Lock()
	val, closed = f.pop()
	f.Unlock()
	return val, closed
}

func (f *FIFO[T]) PopAll() (vals []T, closed bool) {
	f.Lock()
	vals, closed = f.popAll()
	f.Unlock()
	return vals, closed
}

func (f *FIFO[T]) TryPop() (val T, empty bool, closed bool) {
	f.Lock()
	if f.elems == 0 {
		closed = f.closed
		f.Unlock()
		return zero[T](), true, closed
	}
	val, closed = f.pop()
	elems := f.elems
	f.Unlock()
	return val, elems == 0, closed
}

func (f *FIFO[T]) TryPopAll() (vals []T, empty bool, closed bool) {
	f.Lock()
	if f.elems == 0 {
		closed = f.closed
		f.Unlock()
		return nil, true, closed
	}
	vals, closed = f.popAll()
	f.Unlock()
	return vals, len(vals) == 0, closed
}

func (f *FIFO[T]) pop() (T, bool) {
	for f.elems == 0 {
		if f.closed {
			return zero[T](), true
		}
		f.rcond.Wait()
	}
	item := f.queue[f.rCursor]
	f.queue[f.rCursor] = zero[T]()
	f.rCursor = f.wrapIndex(f.rCursor + 1)
	wasFull := f.elems == f.length
	f.elems--
	if wasFull {
		f.wcond.Signal()
	}
	return item, f.closed
}

func (f *FIFO[T]) popAll() ([]T, bool) {
	for f.elems == 0 {
		if f.closed {
			return nil, true
		}
		f.rcond.Wait()
	}
	wasFull := f.elems == f.length
	n := f.elems
	items := make([]T, n)
	for i := 0; i < n; i++ {
		items[i] = f.queue[f.rCursor]
		f.queue[f.rCursor] = zero[T]()
		f.rCursor = f.wrapIndex(f.rCursor + 1)
	}
	f.elems = 0
	if wasFull {
		f.wcond.Broadcast()
	}
	return items, f.closed
}

func (f *FIFO[T]) Close() {
	f.Lock()
	f.closed = true
	f.Unlock()
	f.rcond.Broadcast()
	f.wcond.Broadcast()
}

func (f *FIFO[T]) wrapIndex(index int) int {
	return index & (f.length - 1) // equivalent to index % f.length
}
