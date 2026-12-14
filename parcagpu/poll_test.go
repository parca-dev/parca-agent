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
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeReader blocks in ReadInto like *ringbuf.Reader: until a record
// arrives, the deadline passes, or it is closed.
type fakeReader struct {
	records   chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	deadline  time.Time // only used by the polling goroutine
}

func newFakeReader() *fakeReader {
	return &fakeReader{records: make(chan []byte), closed: make(chan struct{})}
}

func (f *fakeReader) SetDeadline(t time.Time) { f.deadline = t }

func (f *fakeReader) ReadInto(rec *ringbuf.Record) error {
	var timeout <-chan time.Time
	if !f.deadline.IsZero() {
		timeout = time.After(time.Until(f.deadline))
	}
	select {
	case b := <-f.records:
		rec.RawSample = b
		return nil
	case <-timeout:
		return os.ErrDeadlineExceeded
	case <-f.closed:
		return ringbuf.ErrClosed
	}
}

func (f *fakeReader) Close() error {
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

// TestPollEventsRunsTasksWhileIdle checks that the periodic tasks (batch
// flush, fixer cleanup) keep running while no record arrives, and that
// shutdown doesn't wait for one.
func TestPollEventsRunsTasksWhileIdle(t *testing.T) {
	r := newFakeReader()
	t.Cleanup(func() { r.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var runs, handled, readErrors atomic.Int32
	stopped := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		pollEvents(ctx, r, func(*ringbuf.Record) { handled.Add(1) },
			func() { readErrors.Add(1) }, func() { close(stopped) },
			periodic{10 * time.Millisecond, func() { runs.Add(1) }})
	}()

	r.records <- []byte{1, 2, 3, 4}
	require.Eventually(t, func() bool { return runs.Load() >= 3 }, 5*time.Second,
		5*time.Millisecond, "periodic task must run while no records arrive")
	assert.Equal(t, int32(1), handled.Load())
	assert.Zero(t, readErrors.Load(), "an idle read must not count as an error")

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pollEvents must return on ctx done while no records arrive")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("stop must run on ctx done")
	}
}
