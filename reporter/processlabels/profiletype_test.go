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

package processlabels

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/model/relabel"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/ebpf-profiler/libpf"

	"github.com/parca-dev/parca-agent/reporter/metadata"
)

// podLabelProvider stands in for pod discovery and counts its calls.
type podLabelProvider struct{ calls int }

func (p *podLabelProvider) AddMetadata(_ context.Context, _ libpf.PID, lb *labels.Builder) bool {
	p.calls++
	lb.Set("__meta_kubernetes_pod_label_cpu_profiling", "false")
	return true
}

func newTestResolver(t *testing.T, rules []*relabel.Config) (*Resolver, *podLabelProvider) {
	t.Helper()
	p := &podLabelProvider{}
	r, err := New(Config{
		CacheSize:      16,
		LabelTTL:       time.Minute,
		NodeName:       "node-1",
		RelabelConfigs: rules,
		Providers:      []metadata.MetadataProvider{p},
	})
	require.NoError(t, err)
	return r, p
}

func TestResolveTypeDropsOnlyMatchingProfileType(t *testing.T) {
	r, p := newTestResolver(t, []*relabel.Config{{
		Action:       relabel.Drop,
		SourceLabels: model.LabelNames{"__meta_kubernetes_pod_label_cpu_profiling", ProfileTypeLabel},
		Separator:    ";",
		Regex:        relabel.MustNewRegexp("false;(samples|off_cpu)"),
	}})
	ctx := context.Background()

	require.False(t, r.ResolveType(ctx, 7, "samples", nil).Keep)
	require.False(t, r.ResolveType(ctx, 7, "off_cpu", nil).Keep)
	gpu := r.ResolveType(ctx, 7, "gpu_kernel_time", nil)
	require.True(t, gpu.Keep)
	require.True(t, r.Resolve(ctx, 7, nil).Keep, "lookups without a profile type are not matched by the rule")

	// Meta labels, including the profile type, never reach the result.
	gpu.Labels.Range(func(l labels.Label) {
		require.NotContains(t, l.Name, model.MetaLabelPrefix)
	})

	// Repeated lookups hit the per-type cache, and the providers ran once
	// for the process across all four types.
	require.False(t, r.ResolveType(ctx, 7, "samples", nil).Keep)
	require.True(t, r.ResolveType(ctx, 7, "gpu_kernel_time", nil).Keep)
	require.Equal(t, 1, p.calls)
}

func TestResolveTypeWithoutTypeRulesSharesProcessResult(t *testing.T) {
	r, p := newTestResolver(t, []*relabel.Config{{
		Action:       relabel.Drop,
		SourceLabels: model.LabelNames{"__meta_kubernetes_pod_label_cpu_profiling"},
		Regex:        relabel.MustNewRegexp("false"),
	}})
	ctx := context.Background()

	require.False(t, r.perType)
	require.False(t, r.ResolveType(ctx, 7, "samples", nil).Keep)
	require.False(t, r.ResolveType(ctx, 7, "gpu_kernel_time", nil).Keep, "a process-wide rule still drops every type")
	require.Equal(t, 1, p.calls)
}

func TestTypedKeyHashSeparatesTypes(t *testing.T) {
	a := typedKey{pid: 42, typ: "samples"}.hash()
	b := typedKey{pid: 42, typ: "gpu_kernel_time"}.hash()
	c := typedKey{pid: 43, typ: "samples"}.hash()
	require.NotEqual(t, a, b)
	require.NotEqual(t, a, c)
	require.Equal(t, a, typedKey{pid: 42, typ: "samples"}.hash())
}
