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

// Package processlabels resolves the label set parca-agent attaches to a
// process and renders it as OTel semantic-convention resource attributes.
//
// It is shared by the profile reporter and GPU metrics so that a
// process's profiles and its GPU metrics carry the same identity: the same
// metadata providers, the same optional relabel config, and the same rendering
// as typed resource attributes.
package processlabels

import (
	"context"
	"strings"
	"time"

	lru "github.com/elastic/go-freelru"
	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/model/relabel"
	"go.opentelemetry.io/ebpf-profiler/libpf"

	"github.com/parca-dev/parca-agent/reporter/metadata"
)

// ProfileTypeLabel names the meta label that carries the profile type a
// sample belongs to, such as "samples" for on-CPU stacks or "gpu_kernel_time"
// for CUDA kernels. Relabel rules that read it decide per profile type instead
// of once per process, so they can drop one kind of sample and keep the rest.
const ProfileTypeLabel = "__meta_profile_type"

// Result is a process's label set after relabelling. Keep is false when a
// relabel rule dropped the process, in which case nothing about it should be
// reported.
type Result struct {
	Labels labels.Labels
	Keep   bool
}

// Config configures a Resolver.
type Config struct {
	CacheSize      uint32
	LabelTTL       time.Duration
	NodeName       string
	RelabelConfigs []*relabel.Config
	Providers      []metadata.MetadataProvider
}

// Resolver produces per-process label sets: the node label, the metadata
// providers' output, relabel-config processing, then deletion of the
// __meta_* discovery labels. Results are cached per PID for the label TTL so
// long-lived processes still pick up metadata changes.
type Resolver struct {
	cfg            Config
	cache          *lru.SyncedLRU[libpf.PID, Result]
	providers      []metadata.MetadataProvider
	relabelConfigs []*relabel.Config
	nodeName       string

	// perType is set when a relabel rule reads ProfileTypeLabel. The
	// providers' output is then cached per PID in discovered, and the
	// relabelled result per PID and profile type in typed, so the providers
	// still run once per process.
	perType    bool
	discovered *lru.SyncedLRU[libpf.PID, discovered]
	typed      *lru.SyncedLRU[typedKey, Result]
}

// discovered is a process's label set before relabelling.
type discovered struct {
	labels    labels.Labels
	cacheable bool
}

type typedKey struct {
	pid libpf.PID
	typ string
}

// hash is FNV-1a over the PID and the profile type name.
func (k typedKey) hash() uint32 {
	h := uint32(2166136261)
	for v := uint32(k.pid); ; v >>= 8 {
		h = (h ^ (v & 0xff)) * 16777619
		if v < 0x100 {
			break
		}
	}
	for i := 0; i < len(k.typ); i++ {
		h = (h ^ uint32(k.typ[i])) * 16777619
	}
	return h
}

// readsProfileType reports whether any rule reads ProfileTypeLabel.
func readsProfileType(cfgs []*relabel.Config) bool {
	for _, c := range cfgs {
		for _, l := range c.SourceLabels {
			if string(l) == ProfileTypeLabel {
				return true
			}
		}
	}
	return false
}

// New builds a Resolver.
func New(cfg Config) (*Resolver, error) {
	cache, err := lru.NewSynced[libpf.PID, Result](cfg.CacheSize, libpf.PID.Hash32)
	if err != nil {
		return nil, err
	}
	cache.SetLifetime(cfg.LabelTTL)
	r := &Resolver{
		cfg:            cfg,
		cache:          cache,
		providers:      cfg.Providers,
		relabelConfigs: cfg.RelabelConfigs,
		nodeName:       cfg.NodeName,
		perType:        readsProfileType(cfg.RelabelConfigs),
	}
	if r.perType {
		if r.discovered, err = lru.NewSynced[libpf.PID, discovered](cfg.CacheSize, libpf.PID.Hash32); err != nil {
			return nil, err
		}
		r.discovered.SetLifetime(cfg.LabelTTL)
		if r.typed, err = lru.NewSynced[typedKey, Result](cfg.CacheSize, typedKey.hash); err != nil {
			return nil, err
		}
		r.typed.SetLifetime(cfg.LabelTTL)
	}
	return r, nil
}

// DefaultProviders returns parca-agent's metadata provider chain. executables
// is the profiler's executable-metadata cache; pass nil outside the profiler,
// which leaves out the main-executable provider. LocalOnly replaces Kubernetes
// and runtime discovery with procfs container ID and pod UID lookups. Providers emit
// semconv keys directly when configured for OTLP.
func DefaultProviders(ctx context.Context, nodeName, agentRevision string,
	executables *lru.SyncedLRU[libpf.FileID, metadata.ExecInfo], cfg metadata.Config,
) ([]metadata.MetadataProvider, error) {
	var cmp metadata.MetadataProvider
	if cfg.LocalOnly {
		cmp = metadata.NewLocalContainerMetadataProvider()
	} else {
		var err error
		cmp, err = metadata.NewContainerMetadataProvider(ctx, nodeName, cfg)
		if err != nil {
			return nil, err
		}
	}
	sysMeta, err := metadata.NewSystemMetadataProvider(cfg)
	if err != nil {
		return nil, err
	}

	providers := []metadata.MetadataProvider{metadata.NewProcessMetadataProvider(cfg)}
	if executables != nil {
		providers = append(providers, metadata.NewMainExecutableMetadataProvider(executables, cfg))
	}
	if !cfg.Semconv || cfg.KeepDiscoveryLabels {
		providers = append(providers, metadata.NewAgentMetadataProvider(agentRevision))
	}
	return append(providers, cmp, sysMeta), nil
}

// Fork returns a Resolver with r's providers and relabel rules but a cache of
// its own, for a caller whose seed differs from r's: the cache is per PID, so
// sharing it would let one caller's seed leak into the other's results.
func (r *Resolver) Fork() (*Resolver, error) { return New(r.cfg) }

// RelabelConfigs returns the relabel rules the Resolver applies.
func (r *Resolver) RelabelConfigs() []*relabel.Config { return r.relabelConfigs }

// Resolve returns pid's labels. seed, if non-nil, sets labels before the
// providers run, so relabel rules can see them; since the result is cached per
// PID, seed must depend only on the process, not on the call.
func (r *Resolver) Resolve(ctx context.Context, pid libpf.PID, seed func(*labels.Builder)) Result {
	return r.ResolveType(ctx, pid, "", seed)
}

// ResolveType is Resolve for samples of one profile type, named by its sample
// type (see ProfileTypeLabel). Rules that read ProfileTypeLabel see typ, and
// the result is cached per PID and type; without such rules typ is ignored and
// every type shares the per-PID result.
func (r *Resolver) ResolveType(ctx context.Context, pid libpf.PID, typ string, seed func(*labels.Builder)) Result {
	if !r.perType {
		if res, ok := r.cache.Get(pid); ok {
			return res
		}
		lb, cacheable := r.discover(ctx, pid, seed)
		res := r.relabel(lb)
		if cacheable {
			r.cache.Add(pid, res)
		}
		return res
	}

	key := typedKey{pid: pid, typ: typ}
	if res, ok := r.typed.Get(key); ok {
		return res
	}
	d, ok := r.discovered.Get(pid)
	if !ok {
		lb, cacheable := r.discover(ctx, pid, seed)
		d = discovered{labels: lb.Labels(), cacheable: cacheable}
		if cacheable {
			r.discovered.Add(pid, d)
		}
	}
	lb := labels.NewBuilder(d.labels)
	if typ != "" {
		lb.Set(ProfileTypeLabel, typ)
	}
	res := r.relabel(lb)
	if d.cacheable {
		r.typed.Add(key, res)
	}
	return res
}

// discover runs the seed and the providers. cacheable is false when a provider
// could not produce complete metadata yet.
func (r *Resolver) discover(ctx context.Context, pid libpf.PID, seed func(*labels.Builder)) (*labels.Builder, bool) {
	lb := &labels.Builder{}
	lb.Set("node", r.nodeName)
	if seed != nil {
		seed(lb)
	}
	cacheable := true
	for _, p := range r.providers {
		cacheable = p.AddMetadata(ctx, pid, lb) && cacheable
	}
	return lb, cacheable
}

// relabel applies the rules and deletes the meta labels afterwards. Other
// internal labels propagate to the target which decides whether they will be
// part of their label set.
func (r *Resolver) relabel(lb *labels.Builder) Result {
	keep := relabel.ProcessBuilder(lb, r.relabelConfigs...)
	lb.Range(func(lbl labels.Label) {
		if strings.HasPrefix(lbl.Name, model.MetaLabelPrefix) {
			lb.Del(lbl.Name)
		}
	})
	return Result{Labels: lb.Labels(), Keep: keep}
}

// Workload names pid's Kubernetes workload from what pod discovery has
// cached, without calling out. ok is false outside Kubernetes, with local
// metadata discovery, and for a pod discovery hasn't seen yet.
func (r *Resolver) Workload(pid libpf.PID) (metadata.Workload, bool) {
	for _, p := range r.providers {
		if wp, ok := p.(metadata.WorkloadProvider); ok {
			if w, ok := wp.Workload(pid); ok {
				return w, true
			}
		}
	}
	return metadata.Workload{}, false
}
