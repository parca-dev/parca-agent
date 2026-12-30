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
	"unsafe"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"

	"github.com/parca-dev/parca-agent/internal/cuptimetrics"
)

const (
	cuptiResultDecoded   = "decoded"
	cuptiResultUnknown   = "unknown"
	cuptiResultNoData    = "no_data"
	cuptiResultReadError = "read_error"

	// Limit both warning volume and memory if corrupted records have arbitrary tags.
	maxUnknownCuptiTypes = 64
)

// Keep the minimum lengths together with the fixed metric label values.
// Variable length events may carry more bytes after their fixed header.
type cuptiEventInfo struct {
	name    string
	minSize uintptr
}

var cuptiEventTypes = map[uint32]cuptiEventInfo{
	gpu.EventTypeKernel:          {"kernel", unsafe.Sizeof(gpu.CuptiKernelEvent{})},
	gpu.EventTypeCubinLoaded:     {"cubin_loaded", unsafe.Sizeof(gpu.CuptiCubinEvent{})},
	gpu.EventTypeCubinLoadedFile: {"cubin_loaded_file", unsafe.Sizeof(gpu.CuptiCubinFileEvent{})},
	gpu.EventTypePCSample:        {"pc_sample", unsafe.Sizeof(gpu.CuptiPCSampleEvent{})},
	gpu.EventTypeStallReasonMap:  {"stall_reason_map", unsafe.Sizeof(gpu.CuptiStallReasonMapEvent{})},
	gpu.EventTypeError:           {"error", unsafe.Sizeof(gpu.CuptiErrorEvent{})},
	gpu.EventTypeGpuConfig:       {"gpu_config", unsafe.Sizeof(gpu.CuptiGpuConfigEvent{})},
	gpu.EventTypeNvtx:            {"nvtx", unsafe.Sizeof(gpu.CuptiNvtxEvent{})},
	gpu.EventTypeNvtxName:        {"nvtx_name", unsafe.Sizeof(gpu.CuptiNvtxNameEvent{})},
	gpu.EventTypeKernelStats:     {"kernel_stats", unsafe.Sizeof(gpu.CuptiKernelStatsEvent{})},
	gpu.EventTypeDeviceInfo:      {"device_info", unsafe.Sizeof(gpu.CuptiDeviceInfoEvent{})},
	gpu.EventTypeCubinUnloaded:   {"cubin_unloaded", unsafe.Sizeof(gpu.CuptiCubinUnloadedEvent{})},
	gpu.EventTypeLog:             {"log", unsafe.Sizeof(gpu.CuptiLogEvent{})},
}

// cuptiEventObservations is owned by the ringbuf reader goroutine.
type cuptiEventObservations struct {
	counter      *prometheus.CounterVec
	warnf        func(string, ...any)
	unknownTypes map[uint32]struct{}
}

func newCuptiEventObservations(reg prometheus.Registerer, warnf func(string, ...any)) *cuptiEventObservations {
	counter := cuptimetrics.Events(reg)
	return &cuptiEventObservations{
		counter: counter, warnf: warnf, unknownTypes: make(map[uint32]struct{}),
	}
}

func (o *cuptiEventObservations) readError() {
	// A failed read has no record and therefore no event type.
	o.counter.WithLabelValues("unknown", cuptiResultReadError).Inc()
}

// observe validates the fixed header before the caller casts it to an event
// struct, records exactly one outcome, and logs the first unknown tag.
// Unknown tags share a single metric label: raw tag values are unbounded.
func (o *cuptiEventObservations) observe(raw []byte) (uint32, string) {
	if len(raw) < 4 {
		o.counter.WithLabelValues("unknown", cuptiResultNoData).Inc()
		return 0, cuptiResultNoData
	}
	eventType := binary.NativeEndian.Uint32(raw[:4])
	info, ok := cuptiEventTypes[eventType]
	if !ok {
		o.counter.WithLabelValues("unknown", cuptiResultUnknown).Inc()
		if _, seen := o.unknownTypes[eventType]; !seen && len(o.unknownTypes) < maxUnknownCuptiTypes {
			o.unknownTypes[eventType] = struct{}{}
			o.warnf("[cuda] cupti_events reader: unknown event type=%d length=%d", eventType, len(raw))
		}
		return eventType, cuptiResultUnknown
	}
	if uintptr(len(raw)) < info.minSize {
		o.counter.WithLabelValues(info.name, cuptiResultNoData).Inc()
		return eventType, cuptiResultNoData
	}
	o.counter.WithLabelValues(info.name, cuptiResultDecoded).Inc()
	return eventType, cuptiResultDecoded
}
