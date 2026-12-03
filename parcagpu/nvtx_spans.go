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
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"google.golang.org/grpc"

	"github.com/parca-dev/parca-agent/internal/log"

	"github.com/parca-dev/parca-agent/reporter/processlabels"
)

// NvtxScope is the instrumentation scope of NVTX spans, and of the log
// records for marks made outside any range.
const NvtxScope = "parca-agent.nvtx"

const (
	nvtxQueueSize = 16384
	// An end can arrive before its start when the two were on different
	// threads: each thread's events are batched and flushed independently
	// (parcagpu flushes a batch at the latest 100ms after its first event).
	nvtxPendingEndTTL = 2 * time.Second
	// Bounds a thread's open-range stack when an app pushes without popping.
	// The oldest range is closed as unclosed to make room.
	nvtxMaxDepth      = 256
	nvtxFlushInterval = time.Second
	// Bounds a process's marks made outside any range per flush, which the
	// span budget does not cover. More are dropped and counted.
	nvtxMaxMarksPerFlush = 1000
	nvtxExportTimeout    = 10 * time.Second
)

// ProcessResourcer renders a process's OTLP resource attributes; see
// gpumetrics.ProcessResourcer, which this matches so NVTX spans carry the same
// resource as the process's profiles.
type ProcessResourcer interface {
	PutResource(pid uint32, attrs pcommon.Map) bool
}

// TraceExportFunc sends one batch of spans.
type TraceExportFunc func(context.Context, ptrace.Traces) error

// NewOTLPTraceExport returns a TraceExportFunc that sends over conn.
func NewOTLPTraceExport(conn *grpc.ClientConn) TraceExportFunc {
	client := ptraceotlp.NewGRPCClient(conn)
	return func(ctx context.Context, td ptrace.Traces) error {
		resp, err := client.Export(ctx, ptraceotlp.NewExportRequestFromTraces(td))
		if err != nil {
			return err
		}
		if ps := resp.PartialSuccess(); ps.RejectedSpans() > 0 {
			return fmt.Errorf("%d spans rejected: %s", ps.RejectedSpans(), ps.ErrorMessage())
		}
		return nil
	}
}

// LogExportFunc sends one batch of log records.
type LogExportFunc func(context.Context, plog.Logs) error

// NewOTLPLogExport returns a LogExportFunc that sends over conn.
func NewOTLPLogExport(conn *grpc.ClientConn) LogExportFunc {
	client := plogotlp.NewGRPCClient(conn)
	return func(ctx context.Context, ld plog.Logs) error {
		resp, err := client.Export(ctx, plogotlp.NewExportRequestFromLogs(ld))
		if err != nil {
			return err
		}
		if ps := resp.PartialSuccess(); ps.RejectedLogRecords() > 0 {
			return fmt.Errorf("%d log records rejected: %s", ps.RejectedLogRecords(), ps.ErrorMessage())
		}
		return nil
	}
}

// NvtxTracerConfig configures an NvtxTracer.
type NvtxTracerConfig struct {
	// MaxSpansPerSec is each process's span budget. Whole traces are kept or
	// dropped when their top-level range opens; 0 means unlimited.
	MaxSpansPerSec float64
}

// NvtxTracer turns NVTX events into OTLP spans. Each top-level range on a
// thread starts a trace; ranges opened inside it are its descendants. Push/pop
// ranges nest per thread; start/end ranges pair by range id and may end on
// another thread. A mark becomes an event on the innermost open range of its
// thread, or a log record if no range is open. Spans and log records are
// exported under the process's own resource, like its profiles.
//
// It implements reporter.NvtxReporter. Events are queued and processed in
// order by Run, so ReportNvtxEvent never blocks the ringbuf reader.
type NvtxTracer struct {
	cfg       NvtxTracerConfig
	resourcer ProcessResourcer
	export    TraceExportFunc
	exportLog LogExportFunc // nil: marks outside ranges are dropped

	in    chan nvtxInput
	procs map[uint32]*nvtxProc

	// Overridable in tests.
	now       func() time.Time
	procAlive func(pid uint32) bool
	// deviceUUID returns the UUID of CUDA ordinal dev in process pid.
	deviceUUID func(pid, dev uint32) (string, bool)

	stats nvtxStats
}

var _ reporter.NvtxReporter = (*NvtxTracer)(nil)

type nvtxStats struct {
	queueDrops, spans, sampledOut, unmatched, exportErrors atomic.Uint64
	marks, markDrops                                       atomic.Uint64
}

type nvtxInput struct {
	ev   samples.NvtxEvent
	name *samples.NvtxResourceNameEvent
}

type nvtxProc struct {
	pid              uint32
	threads          map[uint32][]*nvtxSpan // open push/pop and start/end ranges, by thread
	ranges           map[uint64]*nvtxSpan   // open start/end ranges, by range id
	pendingEnds      map[uint64]nvtxPendingEnd
	threadNames      map[uint32]string
	domainNames      map[uint32]string
	tokens           float64
	refilled         time.Time
	lastEventNs      int64
	out              ptrace.SpanSlice    // finished spans awaiting export
	marks            plog.LogRecordSlice // marks outside any range awaiting export
	resource         pcommon.Map
	keep             bool
	resourceCaptured bool
	// hwIDs caches the GPU UUID of each CUDA ordinal once its mapping has
	// arrived, because the mapping is dropped when the process exits, before
	// its still open ranges are closed.
	hwIDs map[uint32]string
}

type nvtxPendingEnd struct {
	ns      int64
	arrived time.Time
}

type nvtxSpan struct {
	traceID  pcommon.TraceID
	spanID   pcommon.SpanID
	parentID pcommon.SpanID
	kept     bool
	pushPop  bool
	rangeID  uint64
	domain   uint32
	tid      uint32
	name     string
	startNs  int64
	color    uint32
	payload  uint64
	deviceID uint32
	marks    []samples.NvtxEvent
}

// NewNvtxTracer returns a tracer exporting spans through export and marks made
// outside any range through exportLog, which may be nil to drop them.
func NewNvtxTracer(cfg NvtxTracerConfig, resourcer ProcessResourcer, export TraceExportFunc,
	exportLog LogExportFunc,
) *NvtxTracer {
	return &NvtxTracer{
		cfg:       cfg,
		resourcer: resourcer,
		export:    export,
		exportLog: exportLog,
		in:        make(chan nvtxInput, nvtxQueueSize),
		procs:     make(map[uint32]*nvtxProc),
		now:       time.Now,
		procAlive: func(pid uint32) bool {
			_, err := os.Stat("/proc/" + strconv.FormatUint(uint64(pid), 10))
			return err == nil
		},
		deviceUUID: loadDeviceUUID,
	}
}

var errNvtxQueueFull = errors.New("nvtx queue full")

// ReportNvtxEvent implements reporter.NvtxReporter.
func (t *NvtxTracer) ReportNvtxEvent(ev *samples.NvtxEvent) error {
	in := nvtxInput{ev: *ev}
	in.ev.Message = strings.Clone(ev.Message)
	return t.enqueue(in)
}

// ReportNvtxResourceName implements reporter.NvtxReporter.
func (t *NvtxTracer) ReportNvtxResourceName(ev *samples.NvtxResourceNameEvent) error {
	name := *ev
	name.Name = strings.Clone(ev.Name)
	return t.enqueue(nvtxInput{name: &name})
}

func (t *NvtxTracer) enqueue(in nvtxInput) error {
	select {
	case t.in <- in:
		return nil
	default:
		t.stats.queueDrops.Add(1)
		return errNvtxQueueFull
	}
}

// Run processes events until ctx is done, then closes every open range and
// exports what is left.
func (t *NvtxTracer) Run(ctx context.Context) {
	ticker := time.NewTicker(nvtxFlushInterval)
	defer ticker.Stop()
	for {
		select {
		case in := <-t.in:
			t.handle(in)
		case <-ticker.C:
			t.flush(ctx, false)
		case <-ctx.Done():
			// The parent context is done; give the last export its own.
			shutdownCtx, cancel := context.WithTimeout(context.Background(), nvtxExportTimeout)
			t.flush(shutdownCtx, true)
			cancel()
			return
		}
	}
}

func (t *NvtxTracer) handle(in nvtxInput) {
	if in.name != nil {
		p := t.proc(in.name.PID)
		switch in.name.Kind {
		case samples.NvtxResourceOSThread:
			p.threadNames[uint32(in.name.ID)] = in.name.Name
		case samples.NvtxResourceDomain:
			p.domainNames[uint32(in.name.ID)] = in.name.Name
		}
		return
	}

	ev := &in.ev
	p := t.proc(ev.PID)
	p.lastEventNs = max(p.lastEventNs, ev.TimeUnixNano)
	switch ev.Kind {
	case samples.NvtxKindRangePush:
		t.open(p, ev, true)
	case samples.NvtxKindRangePop:
		stack := p.threads[ev.TID]
		for i := len(stack) - 1; i >= 0; i-- {
			if s := stack[i]; s.pushPop && s.domain == ev.DomainID {
				p.threads[ev.TID] = append(stack[:i], stack[i+1:]...)
				t.finish(p, s, ev.TimeUnixNano, false)
				return
			}
		}
		// Typically the agent attached while the range was open.
		t.stats.unmatched.Add(1)
	case samples.NvtxKindRangeStart:
		s := t.open(p, ev, false)
		p.ranges[ev.RangeID] = s
		if end, ok := p.pendingEnds[ev.RangeID]; ok {
			delete(p.pendingEnds, ev.RangeID)
			t.end(p, s, end.ns)
		}
	case samples.NvtxKindRangeEnd:
		if s, ok := p.ranges[ev.RangeID]; ok {
			t.end(p, s, ev.TimeUnixNano)
			return
		}
		p.pendingEnds[ev.RangeID] = nvtxPendingEnd{ns: ev.TimeUnixNano, arrived: t.now()}
	case samples.NvtxKindMark:
		if stack := p.threads[ev.TID]; len(stack) > 0 {
			if s := stack[len(stack)-1]; s.kept {
				s.marks = append(s.marks, *ev)
			}
			return
		}
		t.logMark(p, ev)
	}
}

func (t *NvtxTracer) proc(pid uint32) *nvtxProc {
	p := t.procs[pid]
	if p != nil && (p.resourceCaptured || !t.procAlive(pid)) {
		return p
	}
	if p == nil {
		p = &nvtxProc{
			pid:         pid,
			threads:     make(map[uint32][]*nvtxSpan),
			ranges:      make(map[uint64]*nvtxSpan),
			pendingEnds: make(map[uint64]nvtxPendingEnd),
			threadNames: make(map[uint32]string),
			domainNames: make(map[uint32]string),
			tokens:      t.cfg.MaxSpansPerSec,
			refilled:    t.now(),
			out:         ptrace.NewSpanSlice(),
			marks:       plog.NewLogRecordSlice(),
			hwIDs:       make(map[uint32]string),
		}
		t.procs[pid] = p
	}
	// Resolve at the first event of each flush interval while alive. Keep the
	// last snapshot for queued events and the final export after process exit.
	p.resource = pcommon.NewMap()
	p.keep = t.resourcer.PutResource(pid, p.resource)
	p.resourceCaptured = true
	return p
}

// open starts a span for a push or start event, as a child of the innermost
// open range on the event's thread or else as the root of a new trace.
func (t *NvtxTracer) open(p *nvtxProc, ev *samples.NvtxEvent, pushPop bool) *nvtxSpan {
	s := &nvtxSpan{
		spanID:   newSpanID(),
		pushPop:  pushPop,
		rangeID:  ev.RangeID,
		domain:   ev.DomainID,
		tid:      ev.TID,
		name:     ev.Message,
		startNs:  ev.TimeUnixNano,
		color:    ev.Color,
		payload:  ev.Payload,
		deviceID: ev.DeviceID,
	}
	t.hwID(p, s.deviceID) // caches it while the process's mapping exists
	stack := p.threads[ev.TID]
	if len(stack) > 0 {
		parent := stack[len(stack)-1]
		s.traceID, s.parentID, s.kept = parent.traceID, parent.spanID, parent.kept
	} else {
		s.traceID = newTraceID()
		s.kept = t.admitTrace(p)
	}
	if s.kept {
		// Descendants of an admitted trace are always kept, so a trace is
		// never split; they still draw on the budget, which can go into debt
		// and delays admitting the next trace.
		p.tokens--
	}
	if len(stack) >= nvtxMaxDepth {
		t.close(p, stack[0], ev.TimeUnixNano)
		stack = stack[1:]
	}
	p.threads[ev.TID] = append(stack, s)
	return s
}

// hwID returns the UUID of p's CUDA ordinal dev, as NVML's GPU metrics carry
// it in hw.id, or "" if parcagpu hasn't reported the mapping yet. After a late
// attach that takes up to ~30 s; spans finished before then go without hw.id
// rather than being held back.
func (t *NvtxTracer) hwID(p *nvtxProc, dev uint32) string {
	if dev == math.MaxUint32 {
		return ""
	}
	if id, ok := p.hwIDs[dev]; ok {
		return id
	}
	id, ok := t.deviceUUID(p.pid, dev)
	if !ok {
		return ""
	}
	p.hwIDs[dev] = id
	return id
}

func (t *NvtxTracer) admitTrace(p *nvtxProc) bool {
	if t.cfg.MaxSpansPerSec <= 0 {
		return true
	}
	now := t.now()
	p.tokens = min(p.tokens+now.Sub(p.refilled).Seconds()*t.cfg.MaxSpansPerSec, t.cfg.MaxSpansPerSec)
	p.refilled = now
	return p.tokens >= 1
}

// end finishes a start/end range and takes it off its thread's stack.
func (t *NvtxTracer) end(p *nvtxProc, s *nvtxSpan, ns int64) {
	delete(p.ranges, s.rangeID)
	t.unstack(p, s)
	t.finish(p, s, ns, false)
}

// close finishes s as unclosed, e.g. when its process exited or its thread's
// stack overflowed.
func (t *NvtxTracer) close(p *nvtxProc, s *nvtxSpan, ns int64) {
	if !s.pushPop {
		delete(p.ranges, s.rangeID)
	}
	t.finish(p, s, ns, true)
}

func (t *NvtxTracer) unstack(p *nvtxProc, s *nvtxSpan) {
	stack := p.threads[s.tid]
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i] == s {
			p.threads[s.tid] = append(stack[:i], stack[i+1:]...)
			return
		}
	}
}

func (t *NvtxTracer) finish(p *nvtxProc, s *nvtxSpan, endNs int64, unclosed bool) {
	if !s.kept {
		t.stats.sampledOut.Add(1)
		return
	}
	t.stats.spans.Add(1)
	span := p.out.AppendEmpty()
	span.SetTraceID(s.traceID)
	span.SetSpanID(s.spanID)
	span.SetParentSpanID(s.parentID)
	span.SetKind(ptrace.SpanKindInternal)
	name := s.name
	if name == "" {
		name = "nvtx.range"
	}
	span.SetName(name)
	span.SetStartTimestamp(pcommon.Timestamp(s.startNs))
	span.SetEndTimestamp(pcommon.Timestamp(max(endNs, s.startNs)))

	attrs := span.Attributes()
	attrs.PutInt("thread.id", int64(s.tid))
	if name := p.threadNames[s.tid]; name != "" {
		attrs.PutStr("thread.name", name)
	}
	putDomain(attrs, p, s.domain)
	putColorPayload(attrs, s.color, s.payload)
	if s.deviceID != math.MaxUint32 {
		attrs.PutInt("cuda.device_id", int64(s.deviceID))
		if hwID := t.hwID(p, s.deviceID); hwID != "" {
			attrs.PutStr(attrHwID, hwID)
		}
	}
	if !s.pushPop {
		attrs.PutInt("nvtx.range_id", int64(s.rangeID))
	}
	if unclosed {
		attrs.PutBool("nvtx.unclosed", true)
	}

	for i := range s.marks {
		m := &s.marks[i]
		e := span.Events().AppendEmpty()
		e.SetName(m.Message)
		if m.Message == "" {
			e.SetName("nvtx.mark")
		}
		e.SetTimestamp(pcommon.Timestamp(m.TimeUnixNano))
		if m.DomainID != s.domain {
			putDomain(e.Attributes(), p, m.DomainID)
		}
		putColorPayload(e.Attributes(), m.Color, m.Payload)
	}
}

func putDomain(attrs pcommon.Map, p *nvtxProc, domain uint32) {
	if domain == 0 {
		return
	}
	if name := p.domainNames[domain]; name != "" {
		attrs.PutStr("nvtx.domain", name)
	} else {
		// Named on a later re-announce; parcagpu repeats it every 30s.
		attrs.PutInt("nvtx.domain_id", int64(domain))
	}
}

func putColorPayload(attrs pcommon.Map, color uint32, payload uint64) {
	if color != 0 {
		attrs.PutStr("nvtx.color", "0x"+strconv.FormatUint(uint64(color), 16))
	}
	if payload != 0 {
		attrs.PutInt("nvtx.payload", int64(payload))
	}
}

// flush expires stale state, closes the ranges of exited processes (or of
// every process when final) and exports finished spans.
func (t *NvtxTracer) flush(ctx context.Context, final bool) {
	now := t.now()
	td := ptrace.NewTraces()
	ld := plog.NewLogs()
	for pid, p := range t.procs {
		p.resourceCaptured = false
		for id, end := range p.pendingEnds {
			if now.Sub(end.arrived) > nvtxPendingEndTTL {
				delete(p.pendingEnds, id)
				t.stats.unmatched.Add(1)
			}
		}
		exited := final || !t.procAlive(pid)
		if exited {
			for _, stack := range p.threads {
				for _, s := range stack {
					t.close(p, s, p.lastEventNs)
				}
			}
			delete(t.procs, pid)
		}
		if p.out.Len() == 0 && p.marks.Len() == 0 {
			continue
		}
		if !p.keep {
			// A relabel rule dropped the process.
			p.out = ptrace.NewSpanSlice()
			p.marks = plog.NewLogRecordSlice()
			continue
		}
		if p.out.Len() > 0 {
			rs := td.ResourceSpans().AppendEmpty()
			rs.SetSchemaUrl(processlabels.SchemaURL)
			p.resource.CopyTo(rs.Resource().Attributes())
			ss := rs.ScopeSpans().AppendEmpty()
			ss.Scope().SetName(NvtxScope)
			p.out.MoveAndAppendTo(ss.Spans())
		}
		if p.marks.Len() > 0 {
			rl := ld.ResourceLogs().AppendEmpty()
			rl.SetSchemaUrl(processlabels.SchemaURL)
			p.resource.CopyTo(rl.Resource().Attributes())
			sl := rl.ScopeLogs().AppendEmpty()
			sl.Scope().SetName(NvtxScope)
			p.marks.MoveAndAppendTo(sl.LogRecords())
		}
	}

	if td.SpanCount() > 0 {
		exportCtx, cancel := context.WithTimeout(ctx, nvtxExportTimeout)
		err := t.export(exportCtx, td)
		cancel()
		if err != nil {
			t.stats.exportErrors.Add(1)
			log.Warnf("[cuda] nvtx span export failed (%d spans dropped): %v", td.SpanCount(), err)
		}
	}
	if n := ld.LogRecordCount(); n > 0 {
		exportCtx, cancel := context.WithTimeout(ctx, nvtxExportTimeout)
		err := t.exportLog(exportCtx, ld)
		cancel()
		if err != nil {
			t.stats.exportErrors.Add(1)
			log.Warnf("[cuda] nvtx mark export failed (%d marks dropped): %v", n, err)
		}
	}
	if final {
		log.Debugf("[cuda] nvtx: spans=%d sampled_out=%d unmatched=%d marks=%d mark_drops=%d queue_drops=%d export_errors=%d",
			t.stats.spans.Load(), t.stats.sampledOut.Load(), t.stats.unmatched.Load(),
			t.stats.marks.Load(), t.stats.markDrops.Load(),
			t.stats.queueDrops.Load(), t.stats.exportErrors.Load())
	}
}

// logMark queues a mark made outside any range as a log record, exported with
// the process's spans.
func (t *NvtxTracer) logMark(p *nvtxProc, ev *samples.NvtxEvent) {
	if t.exportLog == nil {
		return
	}
	if p.marks.Len() >= nvtxMaxMarksPerFlush {
		t.stats.markDrops.Add(1)
		return
	}
	t.stats.marks.Add(1)
	rec := p.marks.AppendEmpty()
	rec.SetTimestamp(pcommon.Timestamp(ev.TimeUnixNano))
	rec.SetObservedTimestamp(pcommon.NewTimestampFromTime(t.now()))
	rec.SetEventName("nvtx.mark")
	rec.Body().SetStr("nvtx.mark")
	attrs := rec.Attributes()
	attrs.PutInt("thread.id", int64(ev.TID))
	if name := p.threadNames[ev.TID]; name != "" {
		attrs.PutStr("thread.name", name)
	}
	if ev.Message != "" {
		attrs.PutStr("nvtx.message", ev.Message)
	}
	if ev.DomainID != 0 {
		if name := p.domainNames[ev.DomainID]; name != "" {
			attrs.PutStr("nvtx.domain", name)
		} else {
			attrs.PutInt("nvtx.domain_id", int64(ev.DomainID))
		}
	}
	if ev.Color != 0 {
		attrs.PutStr("nvtx.color", "0x"+strconv.FormatUint(uint64(ev.Color), 16))
	}
	if ev.Payload != 0 {
		attrs.PutInt("nvtx.payload", int64(ev.Payload))
	}
}

func newTraceID() pcommon.TraceID {
	var id pcommon.TraceID
	putUint64(id[:8], rand.Uint64())
	putUint64(id[8:], rand.Uint64())
	return id
}

func newSpanID() pcommon.SpanID {
	var id pcommon.SpanID
	for id.IsEmpty() {
		putUint64(id[:], rand.Uint64())
	}
	return id
}

func putUint64(b []byte, v uint64) {
	for i := range 8 {
		b[i] = byte(v >> (8 * i))
	}
}
