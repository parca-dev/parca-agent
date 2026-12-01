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
	"bytes"
	"cmp"
	"context"
	"maps"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"

	"github.com/parca-dev/parca-agent/gpumetrics"
	"github.com/parca-dev/parca-agent/reporter/processlabels"
)

// KernelStatsScopeName is the OTLP instrumentation scope of the kernel
// execution metrics.
const KernelStatsScopeName = "parca.cuda_kernel_stats"

const (
	metricKernelExecutions = "cuda.kernel.executions"
	metricKernelDuration   = "cuda.kernel.duration"

	attrHwID       = "hw.id"
	attrDeviceID   = "cuda.device.id"
	attrStreamID   = "cuda.stream.id"
	attrKernelName = "cuda.kernel.name"

	// kernelStatsIdleExpiry forgets a live process once parcagpu has sent
	// nothing for it this long. Idle series aren't exported anyway (only
	// changed ones are), so this only bounds memory; if the process runs
	// kernels again its series restart from zero with a new start time.
	// Exited processes are dropped as soon as their last values are out.
	kernelStatsIdleExpiry = 10 * time.Minute

	// kernelStatsDeviceWait is how long a new series waits for its device's
	// UUID before it is exported without hw.id. parcagpu reports the mapping
	// when it creates a context on the device and replays it with the other
	// metadata (every 30s by default), so this covers a late attach; builds
	// without the device_info probe never report it.
	kernelStatsDeviceWait = time.Minute
)

// KernelStatsSink receives parcagpu kernel_stats records from the
// cupti_events reader.
type KernelStatsSink interface {
	AddKernelStats(ev *gpu.CuptiKernelStatsEvent, kernelName string)
}

type kernelSeriesKey struct {
	device uint32
	stream uint32
	name   string
}

type kernelSeries struct {
	executions uint64
	totalNs    uint64
	start      pcommon.Timestamp
	updated    pcommon.Timestamp
	// dirty is set when a delta arrives and cleared when the series is
	// exported: an unchanged cumulative value isn't sent again.
	dirty bool

	// hwID is the GPU's UUID, as NVML metrics carry it in hw.id, or "" if
	// it never arrived. It is settled once (hwIDSettled), before the
	// series is first exported, so the series' attributes never change.
	hwID        string
	hwIDSettled bool
	created     time.Time
}

type kernelStatsProcess struct {
	series  map[kernelSeriesKey]*kernelSeries
	lastSeq uint32
	seen    bool
	updated time.Time

	// startTime is the process's start time from /proc/<pid>/stat when its
	// first record arrived, so a reused PID isn't taken for it; 0 if unknown.
	startTime uint64

	// resource is the process's resource, resolved once (resolved) on the
	// first Produce after its first record, while the process still runs,
	// and reused for its life. Resolving on every export let it degrade as
	// the process exited: once /proc/<pid>/exe and the resolver's labels are
	// gone the same series land on new resources. keep is false if the
	// resourcer dropped the process.
	resource pcommon.Map
	resolved bool
	keep     bool

	// gone is set by the first Produce that finds the process exited. That
	// Produce and records arriving before the next one are still exported;
	// the next Produce drops the process.
	gone bool
}

// KernelStatsProducer turns parcagpu's kernel_stats deltas into cumulative
// OTLP sums per (process, CUDA device, stream, kernel), each with the GPU's
// UUID as hw.id, the key NVML's GPU metrics use, when parcagpu reported it:
//
//   - cuda.kernel.executions: kernel executions, graph kernel nodes included
//   - cuda.kernel.duration:   summed kernel run time, in seconds
//
// parcagpu counts every kernel before its launch rate limiter, so unlike the
// gpu_kernel_time profile these are totals, not samples. They cover only the
// time a profiler was attached to the process. Each process is a resource of
// its own, rendered like its profiles' resource.
type KernelStatsProducer struct {
	resourcer gpumetrics.ProcessResourcer
	now       func() time.Time
	// deviceUUID returns the UUID of CUDA ordinal dev in process pid.
	deviceUUID func(pid, dev uint32) (string, bool)
	// procStat returns pid's state and start time from /proc/<pid>/stat;
	// ok is false if the process doesn't exist.
	procStat func(pid uint32) (stat procStat, ok bool)

	mu    sync.Mutex
	procs map[uint32]*kernelStatsProcess
	lost  uint64 // firings missed, from gaps in the per-process sequence
}

// NewKernelStatsProducer returns a producer that resolves process resources
// with resourcer.
func NewKernelStatsProducer(resourcer gpumetrics.ProcessResourcer) *KernelStatsProducer {
	return &KernelStatsProducer{
		resourcer:  resourcer,
		now:        time.Now,
		deviceUUID: loadDeviceUUID,
		procStat:   readProcStat,
		procs:      map[uint32]*kernelStatsProcess{},
	}
}

// procStat is what the producer needs from /proc/<pid>/stat.
type procStat struct {
	state     byte   // R, S, D, Z (zombie), X (dead), ...
	startTime uint64 // clock ticks after boot
}

// exited reports whether the process is done: a zombie still has its
// /proc entry, but no longer its executable or its labels.
func (s procStat) exited() bool { return s.state == 'Z' || s.state == 'X' }

func readProcStat(pid uint32) (procStat, bool) {
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/stat")
	if err != nil {
		return procStat{}, false
	}
	return parseProcStat(b)
}

// parseProcStat parses the state (field 3) and start time (field 22) of a
// /proc/<pid>/stat line. The command name (field 2) is parenthesized and may
// itself hold spaces and parentheses, so fields are counted from its last ')'.
func parseProcStat(b []byte) (procStat, bool) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return procStat{}, false
	}
	f := bytes.Fields(b[i+1:])
	if len(f) < 20 || len(f[0]) != 1 {
		return procStat{}, false
	}
	start, err := strconv.ParseUint(string(f[19]), 10, 64)
	if err != nil {
		return procStat{}, false
	}
	return procStat{state: f[0][0], startTime: start}, true
}

func loadDeviceUUID(pid, dev uint32) (string, bool) {
	info, ok := gpu.LoadDeviceInfo(pid, dev)
	if !ok {
		return "", false
	}
	return info.UUIDString(), true
}

// AddKernelStats adds one kernel_stats delta.
func (p *KernelStatsProducer) AddKernelStats(ev *gpu.CuptiKernelStatsEvent, kernelName string) {
	now := p.now()
	ts := pcommon.NewTimestampFromTime(now)

	p.mu.Lock()
	defer p.mu.Unlock()

	proc := p.procs[ev.Pid]
	if proc == nil {
		proc = &kernelStatsProcess{series: map[kernelSeriesKey]*kernelSeries{}}
		if st, ok := p.procStat(ev.Pid); ok {
			proc.startTime = st.startTime
		}
		p.procs[ev.Pid] = proc
	}
	// A firing with more entries than one probe call holds repeats its
	// sequence number, so only a jump forward means a firing went missing.
	// A smaller number means the PID was reused by a new process.
	if proc.seen && ev.Seq > proc.lastSeq+1 {
		p.lost += uint64(ev.Seq - proc.lastSeq - 1)
	}
	proc.lastSeq, proc.seen = ev.Seq, true
	proc.updated = now

	key := kernelSeriesKey{device: ev.DeviceID, stream: ev.StreamID, name: kernelName}
	s := proc.series[key]
	if s == nil {
		s = &kernelSeries{start: ts, created: now}
		proc.series[key] = s
	}
	s.executions += ev.Executions
	s.totalNs += ev.TotalNs
	s.updated = ts
	s.dirty = true
}

// LostFirings returns and resets the number of kernel_stats firings detected
// as missing since the last call.
func (p *KernelStatsProducer) LostFirings() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.lost
	p.lost = 0
	return n
}

// Collect only expires idle processes; records arrive through
// AddKernelStats, and exited processes are dropped by Produce.
func (p *KernelStatsProducer) Collect(ctx context.Context) error {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			p.expire()
		}
	}
}

func (p *KernelStatsProducer) expire() {
	cutoff := p.now().Add(-kernelStatsIdleExpiry)
	p.mu.Lock()
	defer p.mu.Unlock()
	maps.DeleteFunc(p.procs, func(_ uint32, proc *kernelStatsProcess) bool {
		return proc.updated.Before(cutoff)
	})
}

type kernelSeriesSnapshot struct {
	key kernelSeriesKey
	kernelSeries
}

// settleHwID settles s's hw.id if it can, and reports whether it is
// settled. Called with p.mu held.
func (p *KernelStatsProducer) settleHwID(pid uint32, k kernelSeriesKey, s *kernelSeries, now time.Time) bool {
	if s.hwIDSettled {
		return true
	}
	if uuid, ok := p.deviceUUID(pid, k.device); ok {
		s.hwID, s.hwIDSettled = uuid, true
	} else if now.Sub(s.created) >= kernelStatsDeviceWait {
		s.hwIDSettled = true
	}
	return s.hwIDSettled
}

// kernelStatsExport is one process's share of a Produce.
type kernelStatsExport struct {
	pid      uint32
	resource pcommon.Map
	series   []kernelSeriesSnapshot
}

// Produce renders the cumulative sums of the series that changed since the
// last Produce: a series isn't sent while its process runs no kernels in it.
// A series is also held back until its hw.id is settled (see
// kernelStatsDeviceWait). Each process is rendered with the resource
// resolved on its first Produce, and dropped on the Produce after the one
// that first finds it exited.
func (p *KernelStatsProducer) Produce(_ pmetric.MetricSlice, resources pmetric.ResourceMetricsSlice) error {
	// Liveness and resources come from procfs and the resolver; look them
	// up without holding p.mu, which the event reader needs.
	p.mu.Lock()
	type check struct {
		pid       uint32
		startTime uint64
		resolve   bool
	}
	checks := make([]check, 0, len(p.procs))
	for pid, proc := range p.procs {
		checks = append(checks, check{pid, proc.startTime, !proc.resolved})
	}
	p.mu.Unlock()

	type checked struct {
		exited   bool
		resolved bool
		resource pcommon.Map
		keep     bool
	}
	results := make(map[uint32]checked, len(checks))
	for _, c := range checks {
		var r checked
		st, ok := p.procStat(c.pid)
		r.exited = !ok || st.exited() || (c.startTime != 0 && st.startTime != c.startTime)
		if c.resolve {
			r.resolved = true
			r.resource = pcommon.NewMap()
			r.keep = p.resourcer.PutResource(c.pid, r.resource)
		}
		results[c.pid] = r
	}

	now := p.now()
	p.mu.Lock()
	var out []kernelStatsExport
	for pid, r := range results {
		proc := p.procs[pid]
		if proc == nil {
			continue // expired meanwhile
		}
		if !proc.resolved {
			if !r.resolved {
				continue // replaced meanwhile; resolved next time
			}
			proc.resource, proc.keep, proc.resolved = r.resource, r.keep, true
		}
		var ss []kernelSeriesSnapshot
		for k, s := range proc.series {
			if !s.dirty {
				continue
			}
			if !p.settleHwID(pid, k, s, now) && r.exited {
				// No more time to wait for the device's UUID.
				s.hwIDSettled = true
			}
			if s.hwIDSettled {
				ss = append(ss, kernelSeriesSnapshot{key: k, kernelSeries: *s})
				s.dirty = false
			}
		}
		if r.exited {
			if proc.gone && len(ss) == 0 {
				// Its last values went out on the previous Produce.
				delete(p.procs, pid)
				continue
			}
			proc.gone = true
		}
		if proc.keep && len(ss) > 0 {
			out = append(out, kernelStatsExport{pid, proc.resource, ss})
		}
	}
	p.mu.Unlock()

	slices.SortFunc(out, func(a, b kernelStatsExport) int { return cmp.Compare(a.pid, b.pid) })
	for _, e := range out {
		slices.SortFunc(e.series, func(a, b kernelSeriesSnapshot) int {
			return cmp.Or(cmp.Compare(a.key.device, b.key.device),
				cmp.Compare(a.key.stream, b.key.stream),
				cmp.Compare(a.key.name, b.key.name))
		})

		rm := resources.AppendEmpty()
		rm.SetSchemaUrl(processlabels.SchemaURL)
		e.resource.CopyTo(rm.Resource().Attributes())
		sm := rm.ScopeMetrics().AppendEmpty()
		sm.SetSchemaUrl(processlabels.SchemaURL)
		sm.Scope().SetName(KernelStatsScopeName)

		execs := newCumulativeSum(sm.Metrics(), metricKernelExecutions, "{execution}",
			"CUDA kernel executions, graph kernel nodes included, while profiled.")
		dur := newCumulativeSum(sm.Metrics(), metricKernelDuration, "s",
			"Summed CUDA kernel run time while profiled.")
		for _, s := range e.series {
			dp := execs.DataPoints().AppendEmpty()
			putKernelAttrs(dp.Attributes(), s)
			dp.SetStartTimestamp(s.start)
			dp.SetTimestamp(s.updated)
			dp.SetIntValue(int64(s.executions))

			dp = dur.DataPoints().AppendEmpty()
			putKernelAttrs(dp.Attributes(), s)
			dp.SetStartTimestamp(s.start)
			dp.SetTimestamp(s.updated)
			dp.SetDoubleValue(float64(s.totalNs) / 1e9)
		}
	}
	return nil
}

func newCumulativeSum(ms pmetric.MetricSlice, name, unit, desc string) pmetric.Sum {
	m := ms.AppendEmpty()
	m.SetName(name)
	m.SetUnit(unit)
	m.SetDescription(desc)
	sum := m.SetEmptySum()
	sum.SetIsMonotonic(true)
	sum.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	return sum
}

func putKernelAttrs(attrs pcommon.Map, s kernelSeriesSnapshot) {
	if s.hwID != "" {
		attrs.PutStr(attrHwID, s.hwID)
	}
	attrs.PutInt(attrDeviceID, int64(s.key.device))
	attrs.PutInt(attrStreamID, int64(s.key.stream))
	attrs.PutStr(attrKernelName, s.key.name)
}
