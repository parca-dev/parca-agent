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

package flags

import (
	"context"
	"fmt"
	"os"
	"strings"

	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutmetric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// NewMeterProvider returns a MeterProvider that pushes metrics over OTLP to
// the same endpoint, with the same exporter kind and resource, as the agent's
// traces. The export interval is the SDK default (60s), overridable with
// OTEL_METRIC_EXPORT_INTERVAL.
//
// It is deliberately not installed as the global MeterProvider: libraries
// that fall back to the global one (otelgrpc, for instance) would start
// exporting metrics too. Callers hand out its meters explicitly.
func NewMeterProvider(ctx context.Context, version, exType, otlpAddress string, externalLabels map[string]string) (*sdkmetric.MeterProvider, error) {
	exp, err := newMetricExporter(ctx, exType, otlpAddress)
	if err != nil {
		return nil, err
	}

	res, err := resources(ctx, version, externalLabels)
	if err != nil {
		return nil, fmt.Errorf("failed to create resource: %w", err)
	}

	return sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp)),
	), nil
}

func newMetricExporter(ctx context.Context, exType, otlpAddress string) (sdkmetric.Exporter, error) {
	switch strings.ToLower(exType) {
	case string(ExporterTypeGRPC):
		return otlpmetricgrpc.New(ctx,
			otlpmetricgrpc.WithInsecure(),
			otlpmetricgrpc.WithEndpoint(otlpAddress),
		)
	case string(ExporterTypeHTTP):
		return otlpmetrichttp.New(ctx,
			otlpmetrichttp.WithInsecure(),
			otlpmetrichttp.WithEndpoint(otlpAddress),
		)
	case string(ExporterTypeStdio):
		return stdoutmetric.New(
			stdoutmetric.WithWriter(os.Stdout),
			stdoutmetric.WithPrettyPrint(),
		)
	default:
		return nil, fmt.Errorf("unknown exporter type: %s", exType)
	}
}
