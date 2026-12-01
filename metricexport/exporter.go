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

// Package metricexport provides a small OTLP metrics egress path for
// parca-agent. It is deliberately generic: a Producer collects gauge/sum
// metrics in the background and renders them into a pmetric.MetricSlice on
// demand, and the Exporter periodically batches every producer's output into a
// single OTLP ExportMetricsServiceRequest and ships it over an existing
// remote-store gRPC connection (the same one used for profiles).
//
// The GPU metrics collector (package gpumetrics) is the first Producer, but
// nothing here is GPU-specific — any subsystem that wants to emit metrics to
// the remote store can register a Producer.
package metricexport

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pmetric/pmetricotlp"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"

	"github.com/parca-dev/parca-agent/reporter/processlabels"
)

// Producer collects metrics in the background (Collect, blocking until ctx is
// cancelled) and renders the metrics accumulated so far (Produce, called
// periodically by the Exporter). Implementations must be safe for Produce and
// Collect to run concurrently.
type Producer interface {
	// Produce appends the metrics collected since the last call. Metrics about
	// the host go into host, which is under the Exporter's resource and the
	// producer's scope. Metrics about some other entity, such as a process,
	// go into resources as ResourceMetrics of their own, which the producer
	// fills in completely: resource, schema URL, and scope.
	Produce(host pmetric.MetricSlice, resources pmetric.ResourceMetricsSlice) error
	// Collect runs the background collection loop until ctx is cancelled.
	Collect(ctx context.Context) error
}

// ProducerConfig pairs a Producer with the OTLP instrumentation scope its
// metrics are reported under.
type ProducerConfig struct {
	Producer  Producer
	ScopeName string
}

// Exporter periodically renders all registered producers into a single OTLP
// metrics request and sends it over conn.
type Exporter struct {
	client         pmetricotlp.GRPCClient
	interval       time.Duration
	producers      []ProducerConfig
	resourceAttrs  map[string]any
	externalLabels map[string]string
}

// NewExporter builds an Exporter that ships metrics over conn (typically the
// agent's existing remote-store connection) every interval. resourceAttrs are
// attached to the host's OTLP Resource (e.g. {"host.name": <node name>}).
func NewExporter(conn *grpc.ClientConn, interval time.Duration, resourceAttrs map[string]any, externalLabels map[string]string) *Exporter {
	return &Exporter{
		client:         pmetricotlp.NewGRPCClient(conn),
		interval:       interval,
		resourceAttrs:  resourceAttrs,
		externalLabels: externalLabels,
	}
}

// AddProducer registers a producer. Call before Run/Collect.
func (e *Exporter) AddProducer(p ProducerConfig) {
	e.producers = append(e.producers, p)
}

// collect gathers one export's metrics from the producers: the host
// resource first, holding a scope per producer that reported host metrics,
// then the resources the producers added. The host resource is left out if
// no producer reported host metrics.
func (e *Exporter) collect() (pmetric.Metrics, error) {
	m := pmetric.NewMetrics()
	r := m.ResourceMetrics().AppendEmpty()
	r.SetSchemaUrl(processlabels.SchemaURL)
	if err := r.Resource().Attributes().FromRaw(e.resourceAttrs); err != nil {
		return m, err
	}
	processlabels.PutExternalAttributes(r.Resource().Attributes(), e.externalLabels)
	// Collected separately and appended last so the host resource stays
	// first and producers can't disturb it.
	others := pmetric.NewResourceMetricsSlice()
	for _, p := range e.producers {
		s := r.ScopeMetrics().AppendEmpty()
		s.SetSchemaUrl(processlabels.SchemaURL)
		s.Scope().SetName(p.ScopeName)
		if err := p.Producer.Produce(s.Metrics(), others); err != nil {
			slog.Warn("metrics producer failed to produce", "scope", p.ScopeName, "err", err)
		}
	}
	r.ScopeMetrics().RemoveIf(func(s pmetric.ScopeMetrics) bool { return s.Metrics().Len() == 0 })
	if r.ScopeMetrics().Len() == 0 {
		m = pmetric.NewMetrics()
	}
	others.MoveAndAppendTo(m.ResourceMetrics())
	return m, nil
}

func (e *Exporter) report(ctx context.Context) error {
	m, err := e.collect()
	if err != nil {
		return err
	}

	dpc := m.DataPointCount()
	if dpc == 0 {
		return nil
	}

	req := pmetricotlp.NewExportRequestFromMetrics(m)
	start := time.Now()
	resp, err := e.client.Export(ctx, req)
	if err != nil {
		return fmt.Errorf("otlp metrics export failed: %w", err)
	}
	if ps := resp.PartialSuccess(); ps.RejectedDataPoints() > 0 || ps.ErrorMessage() != "" {
		slog.Warn("otlp metrics partial success",
			"rejected", ps.RejectedDataPoints(), "message", ps.ErrorMessage())
	}
	slog.Debug("otlp metrics export succeeded",
		"data_points", dpc, "duration", time.Since(start))
	return nil
}

// Run starts every producer's background collection loop and the periodic
// export loop, blocking until ctx is cancelled or a fatal error occurs.
func (e *Exporter) Run(ctx context.Context) error {
	if len(e.producers) == 0 {
		return errors.New("metricexport: no producers configured")
	}
	slog.Info("starting otlp metrics exporter", "producers", len(e.producers))

	g, ctx := errgroup.WithContext(ctx)

	// Background collection loops, one per producer.
	for _, p := range e.producers {
		g.Go(func() error {
			return p.Producer.Collect(ctx)
		})
	}

	// Periodic export loop.
	g.Go(func() error {
		tick := time.NewTicker(e.interval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
				if err := e.report(ctx); err != nil {
					// Don't tear the agent down over a transient export
					// failure; log and keep collecting.
					slog.Warn("failed to send otlp metrics", "err", err)
				}
				tick.Reset(addJitter(e.interval, 0.2))
			}
		}
	})

	return g.Wait()
}

// addJitter adds +/- jitter (jitter is [0..1]) to baseDuration.
// Originally copied from go.opentelemetry.io/ebpf-profiler.
func addJitter(baseDuration time.Duration, jitter float64) time.Duration {
	if jitter < 0.0 || jitter > 1.0 {
		return baseDuration
	}
	//nolint:gosec
	return time.Duration((1 + jitter - 2*jitter*rand.Float64()) * float64(baseDuration))
}
