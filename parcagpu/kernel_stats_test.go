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
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"
)

// kernelStatsResourcer names each process by PID and drops PIDs in drop.
// If calls is set, it counts the calls per PID and puts the count in
// "resolve.count", so a test can see which resolution a resource came from.
type kernelStatsResourcer struct {
	drop  map[uint32]bool
	calls map[uint32]int
}

func (r kernelStatsResourcer) PutResource(pid uint32, attrs pcommon.Map) bool {
	if r.drop[pid] {
		return false
	}
	attrs.PutInt("process.pid", int64(pid))
	if r.calls != nil {
		r.calls[pid]++
		attrs.PutInt("resolve.count", int64(r.calls[pid]))
	}
	return true
}

// fakeProcs answers procStat; a PID not in it is running with start time 1.
type fakeProcs map[uint32]*procStat

func (f fakeProcs) stat(pid uint32) (procStat, bool) {
	st, ok := f[pid]
	if !ok {
		return procStat{state: 'S', startTime: 1}, true
	}
	if st == nil {
		return procStat{}, false
	}
	return *st, true
}

// fakeDevices answers deviceUUID from a map keyed by pid and CUDA ordinal.
type fakeDevices map[[2]uint32]string

func (d fakeDevices) uuid(pid, dev uint32) (string, bool) {
	u, ok := d[[2]uint32{pid, dev}]
	return u, ok
}

// newTestProducer returns a producer whose every device resolves to
// "GPU-<pid>-<dev>", unless devices is given.
func newTestProducer(r kernelStatsResourcer, devices ...fakeDevices) *KernelStatsProducer {
	p := NewKernelStatsProducer(r)
	p.procStat = fakeProcs{}.stat
	if len(devices) > 0 {
		p.deviceUUID = devices[0].uuid
	} else {
		p.deviceUUID = func(pid, dev uint32) (string, bool) {
			return fmt.Sprintf("GPU-%d-%d", pid, dev), true
		}
	}
	return p
}

func statsEvent(pid, seq, dev, stream uint32, execs, ns uint64) *gpu.CuptiKernelStatsEvent {
	return &gpu.CuptiKernelStatsEvent{
		EventType:  gpu.EventTypeKernelStats,
		Pid:        pid,
		Seq:        seq,
		DeviceID:   dev,
		StreamID:   stream,
		Executions: execs,
		TotalNs:    ns,
	}
}

type point struct {
	execs int64
	secs  float64
	hwID  string // "" if the series has no hw.id
}

// produce renders p and returns, per PID, the points keyed by kernel name and
// stream, checking that both metrics carry the same series.
func produce(t *testing.T, p *KernelStatsProducer) map[int64]map[string]point {
	t.Helper()
	rms := pmetric.NewResourceMetricsSlice()
	require.NoError(t, p.Produce(pmetric.NewMetricSlice(), rms))

	out := map[int64]map[string]point{}
	for i := 0; i < rms.Len(); i++ {
		rm := rms.At(i)
		pid, ok := rm.Resource().Attributes().Get("process.pid")
		require.True(t, ok)
		sm := rm.ScopeMetrics().At(0)
		require.Equal(t, KernelStatsScopeName, sm.Scope().Name())
		require.Equal(t, 2, sm.Metrics().Len())

		execs, dur := sm.Metrics().At(0), sm.Metrics().At(1)
		require.Equal(t, metricKernelExecutions, execs.Name())
		require.Equal(t, metricKernelDuration, dur.Name())
		require.Equal(t, "s", dur.Unit())
		for _, m := range []pmetric.Metric{execs, dur} {
			require.True(t, m.Sum().IsMonotonic())
			require.Equal(t, pmetric.AggregationTemporalityCumulative, m.Sum().AggregationTemporality())
		}

		pts := map[string]point{}
		for j := 0; j < execs.Sum().DataPoints().Len(); j++ {
			e, d := execs.Sum().DataPoints().At(j), dur.Sum().DataPoints().At(j)
			require.Equal(t, e.Attributes().AsRaw(), d.Attributes().AsRaw())
			name, _ := e.Attributes().Get(attrKernelName)
			stream, _ := e.Attributes().Get(attrStreamID)
			var hwID string
			if v, ok := e.Attributes().Get(attrHwID); ok {
				hwID = v.Str()
			}
			pts[name.Str()+"/"+stream.AsString()] = point{e.IntValue(), d.DoubleValue(), hwID}
		}
		out[pid.Int()] = pts
	}
	return out
}

func TestKernelStatsProducerAccumulates(t *testing.T) {
	p := newTestProducer(kernelStatsResourcer{})

	p.AddKernelStats(statsEvent(10, 0, 0, 13, 100, 2e9), "kernelA")
	p.AddKernelStats(statsEvent(10, 0, 0, 14, 5, 5e8), "kernelB")
	// Same firing split across probe calls, then the next firing.
	p.AddKernelStats(statsEvent(10, 0, 0, 13, 0, 0), "kernelC")
	p.AddKernelStats(statsEvent(10, 1, 0, 13, 50, 1e9), "kernelA")
	p.AddKernelStats(statsEvent(20, 7, 1, 3, 1, 1e6), "kernelA")

	got := produce(t, p)
	require.Equal(t, map[int64]map[string]point{
		10: {
			"kernelA/13": {150, 3, "GPU-10-0"},
			"kernelB/14": {5, 0.5, "GPU-10-0"},
			"kernelC/13": {0, 0, "GPU-10-0"},
		},
		20: {"kernelA/3": {1, 0.001, "GPU-20-1"}},
	}, got)
	require.Zero(t, p.LostFirings())

	// Sums stay cumulative across Produce calls.
	p.AddKernelStats(statsEvent(10, 2, 0, 13, 1, 0), "kernelA")
	require.Equal(t, int64(151), produce(t, p)[10]["kernelA/13"].execs)
}

func TestKernelStatsProducerLostFirings(t *testing.T) {
	p := newTestProducer(kernelStatsResourcer{})
	p.AddKernelStats(statsEvent(10, 3, 0, 1, 1, 1), "k")
	p.AddKernelStats(statsEvent(10, 6, 0, 1, 1, 1), "k") // 4 and 5 missing
	require.Equal(t, uint64(2), p.LostFirings())
	require.Zero(t, p.LostFirings())

	// A new process reusing the PID starts over at 0; nothing was lost.
	p.AddKernelStats(statsEvent(10, 0, 0, 1, 1, 1), "k")
	require.Zero(t, p.LostFirings())
}

func TestKernelStatsProducerDropsAndExpires(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := newTestProducer(kernelStatsResourcer{drop: map[uint32]bool{20: true}})
	p.now = func() time.Time { return now }

	p.AddKernelStats(statsEvent(10, 0, 0, 1, 1, 1), "k")
	p.AddKernelStats(statsEvent(20, 0, 0, 1, 1, 1), "k")
	got := produce(t, p)
	require.Contains(t, got, int64(10))
	require.NotContains(t, got, int64(20), "relabel-dropped process must not be exported")

	now = now.Add(kernelStatsIdleExpiry + time.Second)
	p.expire()
	require.Empty(t, produce(t, p))
}

func TestKernelStatsProducerWaitsForDeviceUUID(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	devices := fakeDevices{}
	p := newTestProducer(kernelStatsResourcer{}, devices)
	p.now = func() time.Time { return now }

	// Held back until the device's UUID arrives.
	p.AddKernelStats(statsEvent(10, 0, 0, 1, 3, 1e9), "k")
	require.Empty(t, produce(t, p))

	devices[[2]uint32{10, 0}] = "GPU-aaaa"
	require.Equal(t, point{3, 1, "GPU-aaaa"}, produce(t, p)[10]["k/1"])

	// Settled: a later change of mapping doesn't change the series.
	devices[[2]uint32{10, 0}] = "GPU-bbbb"
	p.AddKernelStats(statsEvent(10, 1, 0, 1, 1, 0), "k")
	require.Equal(t, "GPU-aaaa", produce(t, p)[10]["k/1"].hwID)
}

func TestKernelStatsProducerExportsWithoutDeviceUUID(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	devices := fakeDevices{}
	p := newTestProducer(kernelStatsResourcer{}, devices)
	p.now = func() time.Time { return now }

	// A parcagpu without the device_info probe: exported without hw.id once
	// the wait is over, and stays without it.
	p.AddKernelStats(statsEvent(10, 0, 0, 1, 3, 1e9), "k")
	now = now.Add(kernelStatsDeviceWait - time.Second)
	require.Empty(t, produce(t, p))
	now = now.Add(time.Second)
	require.Equal(t, point{3, 1, ""}, produce(t, p)[10]["k/1"])

	devices[[2]uint32{10, 0}] = "GPU-late"
	p.AddKernelStats(statsEvent(10, 1, 0, 1, 1, 0), "k")
	got := produce(t, p)[10]
	require.Contains(t, got, "k/1")
	require.Equal(t, "", got["k/1"].hwID)

	// A series that starts after the mapping arrived gets it.
	p.AddKernelStats(statsEvent(10, 2, 0, 2, 1, 1), "k")
	require.Equal(t, "GPU-late", produce(t, p)[10]["k/2"].hwID)
}

func TestKernelStatsProducerExportsOnlyChangedSeries(t *testing.T) {
	p := newTestProducer(kernelStatsResourcer{})
	p.AddKernelStats(statsEvent(10, 0, 0, 1, 1, 1e9), "a")
	p.AddKernelStats(statsEvent(10, 0, 0, 1, 1, 1e9), "b")
	require.Len(t, produce(t, p)[10], 2)

	// Nothing ran: nothing is sent.
	require.Empty(t, produce(t, p))

	// Only the series that moved is sent, still cumulative.
	p.AddKernelStats(statsEvent(10, 1, 0, 1, 2, 1e9), "b")
	require.Equal(t, map[int64]map[string]point{
		10: {"b/1": {3, 2, "GPU-10-0"}},
	}, produce(t, p))
}

func TestKernelStatsProducerDropsExitedProcess(t *testing.T) {
	for name, exit := range map[string]*procStat{
		"gone":   nil,
		"zombie": {state: 'Z', startTime: 1},
		"reused": {state: 'S', startTime: 2},
	} {
		t.Run(name, func(t *testing.T) {
			procs := fakeProcs{}
			p := newTestProducer(kernelStatsResourcer{})
			p.procStat = procs.stat

			p.AddKernelStats(statsEvent(10, 0, 0, 1, 1, 1), "k")
			require.Contains(t, produce(t, p), int64(10))

			// Deltas from its last firing, then it exits: they still go
			// out, and so do ones read before the next Produce.
			p.AddKernelStats(statsEvent(10, 1, 0, 1, 1, 1), "k")
			procs[10] = exit
			require.Equal(t, int64(2), produce(t, p)[10]["k/1"].execs)
			p.AddKernelStats(statsEvent(10, 2, 0, 1, 1, 1), "k")
			require.Equal(t, int64(3), produce(t, p)[10]["k/1"].execs)

			// Then it is forgotten.
			require.Empty(t, produce(t, p))
			p.mu.Lock()
			require.NotContains(t, p.procs, uint32(10))
			p.mu.Unlock()
		})
	}
}

func TestKernelStatsProducerExitedProcessSkipsDeviceWait(t *testing.T) {
	procs := fakeProcs{}
	p := newTestProducer(kernelStatsResourcer{}, fakeDevices{})
	p.procStat = procs.stat

	p.AddKernelStats(statsEvent(10, 0, 0, 1, 3, 1e9), "k")
	require.Empty(t, produce(t, p), "held back for the device's UUID")

	// The process won't report its UUID any more: send without it.
	procs[10] = nil
	require.Equal(t, point{3, 1, ""}, produce(t, p)[10]["k/1"])
}

func TestKernelStatsProducerResolvesResourceOnce(t *testing.T) {
	r := kernelStatsResourcer{calls: map[uint32]int{}}
	p := newTestProducer(r)

	resolveCount := func() int64 {
		rms := pmetric.NewResourceMetricsSlice()
		require.NoError(t, p.Produce(pmetric.NewMetricSlice(), rms))
		require.Equal(t, 1, rms.Len())
		v, ok := rms.At(0).Resource().Attributes().Get("resolve.count")
		require.True(t, ok)
		return v.Int()
	}
	for i := range uint32(3) {
		p.AddKernelStats(statsEvent(10, i, 0, 1, 1, 1), "k")
		require.Equal(t, int64(1), resolveCount())
	}
	require.Equal(t, 1, r.calls[10])

	// A dropped process isn't asked about again either.
	r.drop = map[uint32]bool{20: true}
	p.resourcer = r
	p.AddKernelStats(statsEvent(20, 0, 0, 1, 1, 1), "k")
	p.AddKernelStats(statsEvent(10, 3, 0, 1, 1, 1), "k")
	require.Equal(t, int64(1), resolveCount())
	p.AddKernelStats(statsEvent(20, 1, 0, 1, 1, 1), "k")
	rms := pmetric.NewResourceMetricsSlice()
	require.NoError(t, p.Produce(pmetric.NewMetricSlice(), rms))
	require.Zero(t, rms.Len())
}

func TestParseProcStat(t *testing.T) {
	// The command name may hold spaces and parentheses.
	line := "1234 (a) (b c)) S 1 1234 1234 0 -1 4194560 100 0 0 0 5 6 0 0 20 0 3 0 987654 1000 200"
	st, ok := parseProcStat([]byte(line))
	require.True(t, ok)
	require.Equal(t, procStat{state: 'S', startTime: 987654}, st)

	st, ok = parseProcStat([]byte("1 (x) Z 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 42 0 0"))
	require.True(t, ok)
	require.True(t, st.exited())

	_, ok = parseProcStat([]byte("1 (x) S 0"))
	require.False(t, ok)
	_, ok = parseProcStat([]byte("garbage"))
	require.False(t, ok)

	// This process, read for real.
	st, ok = readProcStat(uint32(os.Getpid()))
	require.True(t, ok)
	require.False(t, st.exited())
	require.NotZero(t, st.startTime)
}
