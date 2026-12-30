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
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"unsafe"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"
)

func cuptiRecord(eventType uint32, length int) []byte {
	raw := make([]byte, length)
	binary.NativeEndian.PutUint32(raw, eventType)
	return raw
}

func TestCuptiEventObservations(t *testing.T) {
	reg := prometheus.NewRegistry()
	var warnings []string
	o := newCuptiEventObservations(reg, func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})

	// All currently dispatched tags accept the fixed header and larger records,
	// but never pass a truncated event to the unsafe casts in the reader.
	for _, tc := range []struct {
		tag  uint32
		size int
		name string
	}{
		{gpu.EventTypeKernel, int(unsafe.Sizeof(gpu.CuptiKernelEvent{})), "kernel"},
		{gpu.EventTypeCubinLoaded, int(unsafe.Sizeof(gpu.CuptiCubinEvent{})), "cubin_loaded"},
		{gpu.EventTypeCubinLoadedFile, int(unsafe.Sizeof(gpu.CuptiCubinFileEvent{})), "cubin_loaded_file"},
		{gpu.EventTypePCSample, int(unsafe.Sizeof(gpu.CuptiPCSampleEvent{})), "pc_sample"},
		{gpu.EventTypeStallReasonMap, int(unsafe.Sizeof(gpu.CuptiStallReasonMapEvent{})), "stall_reason_map"},
		{gpu.EventTypeError, int(unsafe.Sizeof(gpu.CuptiErrorEvent{})), "error"},
		{gpu.EventTypeGpuConfig, int(unsafe.Sizeof(gpu.CuptiGpuConfigEvent{})), "gpu_config"},
		{gpu.EventTypeNvtx, int(unsafe.Sizeof(gpu.CuptiNvtxEvent{})), "nvtx"},
		{gpu.EventTypeNvtxName, int(unsafe.Sizeof(gpu.CuptiNvtxNameEvent{})), "nvtx_name"},
		{gpu.EventTypeKernelStats, int(unsafe.Sizeof(gpu.CuptiKernelStatsEvent{})), "kernel_stats"},
		{gpu.EventTypeDeviceInfo, int(unsafe.Sizeof(gpu.CuptiDeviceInfoEvent{})), "device_info"},
		{gpu.EventTypeCubinUnloaded, int(unsafe.Sizeof(gpu.CuptiCubinUnloadedEvent{})), "cubin_unloaded"},
		{gpu.EventTypeLog, int(unsafe.Sizeof(gpu.CuptiLogEvent{})), "log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, size := range []int{tc.size, tc.size + 8} {
				tag, result := o.observe(cuptiRecord(tc.tag, size))
				require.Equal(t, tc.tag, tag)
				require.Equal(t, cuptiResultDecoded, result)
			}
			tag, result := o.observe(cuptiRecord(tc.tag, tc.size-1))
			require.Equal(t, tc.tag, tag)
			require.Equal(t, cuptiResultNoData, result)
			require.Equal(t, float64(2), testutil.ToFloat64(o.counter.WithLabelValues(tc.name, cuptiResultDecoded)))
			require.Equal(t, float64(1), testutil.ToFloat64(o.counter.WithLabelValues(tc.name, cuptiResultNoData)))
		})
	}
	_, result := o.observe([]byte{1, 2, 3})
	require.Equal(t, cuptiResultNoData, result)
	for _, length := range []int{12, 20} {
		tag, result := o.observe(cuptiRecord(0xffffffff, length))
		require.Equal(t, uint32(0xffffffff), tag)
		require.Equal(t, cuptiResultUnknown, result)
	}
	o.observe(cuptiRecord(0xfffffffe, 24))
	o.readError()
	require.Equal(t, []string{
		"[cuda] cupti_events reader: unknown event type=4294967295 length=12",
		"[cuda] cupti_events reader: unknown event type=4294967294 length=24",
	}, warnings)

	// Verify the externally registered metric and the bounded unknown label.
	families, err := reg.Gather()
	require.NoError(t, err)
	require.Len(t, families, 1)
	require.Equal(t, "cupti_events_total", families[0].GetName())
	require.Len(t, families[0].Metric, 2*len(cuptiEventTypes)+3)
	require.Equal(t, float64(3), testutil.ToFloat64(o.counter.WithLabelValues("unknown", cuptiResultUnknown)))
	require.Equal(t, float64(1), testutil.ToFloat64(o.counter.WithLabelValues("unknown", cuptiResultNoData)))
	require.Equal(t, float64(1), testutil.ToFloat64(o.counter.WithLabelValues("unknown", cuptiResultReadError)))
}

func TestCuptiUnknownTypesBounded(t *testing.T) {
	reg := prometheus.NewRegistry()
	var warnings []string
	o := newCuptiEventObservations(reg, func(format string, args ...any) {
		warnings = append(warnings, fmt.Sprintf(format, args...))
	})
	for i := uint32(0); i < maxUnknownCuptiTypes+10; i++ {
		o.observe(cuptiRecord(0x80000000+i, 4))
	}
	o.observe(cuptiRecord(0x80000000, 8))
	require.Len(t, warnings, maxUnknownCuptiTypes)
	require.Len(t, o.unknownTypes, maxUnknownCuptiTypes)
	require.NoError(t, testutil.GatherAndCompare(reg, strings.NewReader(fmt.Sprintf(
		"# HELP cupti_events_total CUPTI ring buffer events and read errors by event type and result.\n"+
			"# TYPE cupti_events_total counter\n"+
			"cupti_events_total{result=\"unknown\",type=\"unknown\"} %d\n", maxUnknownCuptiTypes+11))))
}
