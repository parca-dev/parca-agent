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

package reporter

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// TestParcagpuVersionOnGPUProfilesOnly checks the parcagpu version is a
// profile attribute of the profiles parcagpu produces, and is on neither the
// process's resource, which its CPU and off-CPU profiles share, nor those
// profiles.
func TestParcagpuVersionOnGPUProfilesOnly(t *testing.T) {
	b := testBuilder(t)
	b.parcagpuVersion = func(pid int64) string {
		if pid == 1000 {
			return "v0.4.2-3-gabcdef0"
		}
		return ""
	}
	sample := sampleData{Frames: frame(t, libpf.Frame{Type: libpf.NativeFrame}), Value: 1, Timestamp: 1}
	want := map[string]bool{
		"samples":            false,
		"off_cpu":            false,
		"gpu_kernel_time":    true,
		"gpu_time":           true,
		"gpu_pcsample":       true,
		"cuda_blocking_time": true,
	}
	for _, st := range []sampleType{
		cpuSampleType(19), offCPUSampleType, gpuKernelSampleType, gpuMergedSampleType,
		gpuPCSampleType(108413), cudaBlockingSampleType,
	} {
		b.AddSample(resourceLabels{PID: 1000}, st, sample)
		// Another process without parcagpu: its GPU profiles carry nothing.
		b.AddSample(resourceLabels{PID: 2000}, st, sample)
	}
	out := b.Build(time.Unix(0, 0), time.Unix(5, 0))
	dict := out.Dictionary()

	require.Equal(t, 2, out.ResourceProfiles().Len())
	seen := 0
	for i := range out.ResourceProfiles().Len() {
		rp := out.ResourceProfiles().At(i)
		require.NotContains(t, rp.Resource().Attributes().AsRaw(), "parcagpu.version")
		pid, _ := rp.Resource().Attributes().Get("process.pid")
		profiles := rp.ScopeProfiles().At(0).Profiles()
		require.Equal(t, len(want), profiles.Len())
		for j := range profiles.Len() {
			p := profiles.At(j)
			typ := dict.StringTable().At(int(p.SampleType().TypeStrindex()))
			attrs := resolveAttrs(dict, p.AttributeIndices())
			if want[typ] && pid.Int() == 1000 {
				require.Equal(t, map[string]string{"parcagpu.version": "v0.4.2-3-gabcdef0"}, attrs, typ)
				seen++
			} else {
				require.Empty(t, attrs, "pid %d %s", pid.Int(), typ)
			}
		}
	}
	require.Equal(t, 4, seen)
}
