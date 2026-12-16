package reporter

import (
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/model/relabel"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"

	"github.com/parca-dev/parca-agent/reporter/metadata"
	"github.com/parca-dev/parca-agent/reporter/processlabels"
)

// dropAllRelabelConfig returns a relabel config that drops every process, by
// matching the node label every process carries.
func dropAllRelabelConfig(t *testing.T) []*relabel.Config {
	t.Helper()
	re, err := relabel.NewRegexp(".*")
	require.NoError(t, err)
	return []*relabel.Config{{
		Action:       relabel.Drop,
		SourceLabels: model.LabelNames{"node"},
		Regex:        re,
	}}
}

// newTestResolver builds a processlabels.Resolver over the given providers
// only, so tests don't read /proc or talk to a cluster.
func newTestResolver(tb testing.TB, nodeName string, relabelConfigs []*relabel.Config,
	providers ...metadata.MetadataProvider,
) *processlabels.Resolver {
	tb.Helper()
	r, err := processlabels.New(processlabels.Config{
		CacheSize:      8192,
		LabelTTL:       10 * time.Minute,
		NodeName:       nodeName,
		RelabelConfigs: relabelConfigs,
		Providers:      providers,
	})
	require.NoError(tb, err)
	return r
}

func newTestLabeler(t *testing.T) *processLabeler {
	t.Helper()
	return newTestLabelerWithFlags(t, false, false, false)
}

func newTestLabelerWithFlags(t *testing.T, disableCPU, disableThreadID, disableThreadComm bool) *processLabeler {
	t.Helper()

	return &processLabeler{
		resolver: newTestResolver(t, "test-node", nil),
		sampleLabels: sampleLabeler{
			disableCPU:        disableCPU,
			disableThreadID:   disableThreadID,
			disableThreadComm: disableThreadComm,
		},
	}
}

func TestLabelsForTID_CPUCacheMismatch(t *testing.T) {
	l := newTestLabeler(t)

	tid := libpf.PID(1234)
	pid := libpf.PID(1000)

	// First call: TID 1234 on CPU 1 — cache miss, labels built fresh.
	result1 := l.labelsForTID(tid, pid, libpf.NewCommFromString("myprocess"), 1, testProfileTypeSampling, nil)
	require.True(t, result1.keep)
	require.Equal(t, "1", result1.get("cpu"),
		"first call should set cpu=1")

	// Second call: same TID on CPU 3 — should return cpu=3, not stale cpu=1.
	result2 := l.labelsForTID(tid, pid, libpf.NewCommFromString("myprocess"), 3, testProfileTypeSampling, nil)
	require.True(t, result2.keep)
	require.Equal(t, "3", result2.get("cpu"),
		"same TID on different CPU must return the actual cpu value")
}

func TestLabelsForTID_ThreadMigrationPattern(t *testing.T) {
	// Simulates a realistic thread migration scenario:
	// A thread is profiled across multiple ticks, migrating between CPUs.
	l := newTestLabeler(t)

	tid := libpf.PID(4243)
	pid := libpf.PID(4140)

	cpuSequence := []uint32{0, 1, 0, 3, 2, 1, 3, 0}

	for i, cpu := range cpuSequence {
		result := l.labelsForTID(tid, pid, libpf.NewCommFromString("myprocess"), cpu, testProfileTypeSampling, nil)
		require.Equal(t, fmt.Sprint(cpu), result.get("cpu"),
			"tick %d: thread on cpu %d must get cpu=%d in labels", i, cpu, cpu)
	}
}

func TestLabelsForTID_DisableFlags(t *testing.T) {
	tid := libpf.PID(1234)
	pid := libpf.PID(1000)

	t.Run("all enabled", func(t *testing.T) {
		l := newTestLabelerWithFlags(t, false, false, false)
		res := l.labelsForTID(tid, pid, libpf.NewCommFromString("myprocess"), 2, testProfileTypeSampling, nil)
		require.True(t, res.keep)
		require.Equal(t, "2", res.get("cpu"))
		require.Equal(t, "1234", res.get("thread_id"))
		require.Equal(t, "myprocess", res.get("thread_name"))
	})

	t.Run("cpu disabled", func(t *testing.T) {
		l := newTestLabelerWithFlags(t, true, false, false)
		res := l.labelsForTID(tid, pid, libpf.NewCommFromString("myprocess"), 2, testProfileTypeSampling, nil)
		require.True(t, res.keep)
		require.Equal(t, "", res.get("cpu"))
		require.Equal(t, "1234", res.get("thread_id"))
		require.Equal(t, "myprocess", res.get("thread_name"))
	})

	t.Run("thread_id disabled", func(t *testing.T) {
		l := newTestLabelerWithFlags(t, false, true, false)
		res := l.labelsForTID(tid, pid, libpf.NewCommFromString("myprocess"), 2, testProfileTypeSampling, nil)
		require.True(t, res.keep)
		require.Equal(t, "2", res.get("cpu"))
		require.Equal(t, "", res.get("thread_id"))
		require.Equal(t, "myprocess", res.get("thread_name"))
	})

	t.Run("thread_name disabled", func(t *testing.T) {
		l := newTestLabelerWithFlags(t, false, false, true)
		res := l.labelsForTID(tid, pid, libpf.NewCommFromString("myprocess"), 2, testProfileTypeSampling, nil)
		require.True(t, res.keep)
		require.Equal(t, "2", res.get("cpu"))
		require.Equal(t, "1234", res.get("thread_id"))
		require.Equal(t, "", res.get("thread_name"))
	})

	t.Run("all disabled", func(t *testing.T) {
		l := newTestLabelerWithFlags(t, true, true, true)
		res := l.labelsForTID(tid, pid, libpf.NewCommFromString("myprocess"), 2, testProfileTypeSampling, nil)
		require.True(t, res.keep)
		require.Equal(t, "", res.get("cpu"))
		require.Equal(t, "", res.get("thread_id"))
		require.Equal(t, "", res.get("thread_name"))
		// node label should still be present
		require.Equal(t, "test-node", res.get("node"))
	})
}

// TestLabelsForTID_ResourceSampleSplit pins the boundary the OTLP backend
// depends on: process-invariant labels must land in `resource` and per-sample
// patches in `sample`. Getting this wrong does not fail the arrow backends --
// they flatten both -- so only this test catches it.
func TestLabelsForTID_ResourceSampleSplit(t *testing.T) {
	l := newTestLabeler(t)

	res := l.labelsForTID(libpf.PID(1234), libpf.PID(1000),
		libpf.NewCommFromString("myprocess"), 2, testProfileTypeSampling, nil)
	require.True(t, res.keep)

	require.Equal(t, "test-node", res.resource.Get("node"),
		"node is constant for the process and belongs on the resource")
	require.Equal(t, "", res.sample.Get("node"),
		"node must not be duplicated onto every sample")

	for _, spec := range sampleLabelSpecs {
		require.NotEmpty(t, res.sample.Get(spec.name),
			"%s is a per-sample patch and belongs on the sample", spec.name)
		require.Empty(t, res.resource.Get(spec.name),
			"%s must not be on the resource", spec.name)
	}
}

// TestLabelsForTID_DroppedProcessHasNoLabels asserts a relabel drop short
// circuits before the per-sample patch work.
func TestLabelsForTID_DroppedProcessHasNoLabels(t *testing.T) {
	l := newTestLabeler(t)
	l.resolver = newTestResolver(t, "test-node", dropAllRelabelConfig(t))

	res := l.labelsForTID(libpf.PID(1234), libpf.PID(1000),
		libpf.NewCommFromString("myprocess"), 2, testProfileTypeSampling, nil)
	require.False(t, res.keep, "relabeling must drop this process")
	require.Empty(t, res.sample, "a dropped process must not accrue sample labels")
}

// TestLabelsForTID_ProfileTypeRelabel checks that a rule reading the profile
// type drops one kind of sample from a process and keeps the others.
func TestLabelsForTID_ProfileTypeRelabel(t *testing.T) {
	l := newTestLabeler(t)
	l.resolver = newTestResolver(t, "test-node", []*relabel.Config{{
		Action:       relabel.Drop,
		SourceLabels: model.LabelNames{"node", processlabels.ProfileTypeLabel},
		Separator:    ";",
		Regex:        relabel.MustNewRegexp("test-node;(samples|off_cpu)"),
	}})
	comm := libpf.NewCommFromString("trainer")

	for _, tc := range []struct {
		name string
		typ  *samples.TypeMetadata
		keep bool
	}{
		{"cpu", testProfileTypeSampling, false},
		{"off-cpu", testProfileTypeOffCPU, false},
		{"cuda", gpu.ProfileTypeCuda, true},
		{"probe", testProfileTypeProbe, true},
		{"memory", nil, true},
	} {
		res := l.labelsForTID(libpf.PID(1234), libpf.PID(1000), comm, 0, tc.typ, nil)
		require.Equal(t, tc.keep, res.keep, tc.name)
	}
}
