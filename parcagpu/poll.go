// Copyright 2026 The Parca Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package parcagpu

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/cilium/ebpf/ringbuf"
)

// recordReader is the part of *ringbuf.Reader that pollEvents uses.
type recordReader interface {
	ReadInto(rec *ringbuf.Record) error
	SetDeadline(t time.Time)
	Close() error
}

// periodic is a task pollEvents runs every interval.
type periodic struct {
	every time.Duration
	run   func()
}

// pollEvents passes each record from r to handle and runs each task on its
// interval, all on the calling goroutine, until ctx is done or r is closed.
// On ctx done it calls stop, then closes r. readError counts failed reads.
//
// A read waits at most as long as the shortest task interval: ReadInto
// blocks until a record arrives, so without a deadline the tasks and the
// ctx check would stall for as long as no GPU process produces events.
func pollEvents(ctx context.Context, r recordReader, handle func(*ringbuf.Record),
	readError, stop func(), tasks ...periodic,
) {
	readTimeout := time.Second
	cases := make([]*time.Ticker, len(tasks))
	for i, t := range tasks {
		cases[i] = time.NewTicker(t.every)
		defer cases[i].Stop()
		readTimeout = min(readTimeout, t.every)
	}
	// The deadline is only renewed once it has passed: it only matters
	// while the ring is empty, and renewing it per record would cost a
	// clock read and a lock each.
	r.SetDeadline(time.Now().Add(readTimeout))
	var rec ringbuf.Record
	for {
		select {
		case <-ctx.Done():
			stop()
			r.Close()
			return
		default:
		}
		for i, tk := range cases {
			select {
			case <-tk.C:
				tasks[i].run()
			default:
			}
		}
		if err := r.ReadInto(&rec); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				r.SetDeadline(time.Now().Add(readTimeout))
				continue
			}
			readError()
			continue
		}
		handle(&rec)
	}
}
