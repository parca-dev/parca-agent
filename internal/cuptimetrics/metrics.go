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

// Package cuptimetrics describes the shared CUPTI reader and producer counters.
package cuptimetrics

import (
	"errors"

	"github.com/prometheus/client_golang/prometheus"
)

const Name = "cupti_events_total"

// Events is shared by the reader and the reporter's eBPF metric bridge.
// Both may register first: reuse the same vector for the same registry.
func Events(reg prometheus.Registerer) *prometheus.CounterVec {
	counter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: Name,
		Help: "CUPTI ring buffer events and read errors by event type and result.",
	}, []string{"type", "result"})
	if reg == nil {
		return counter
	}
	if err := reg.Register(counter); err != nil {
		var already prometheus.AlreadyRegisteredError
		if errors.As(err, &already) {
			if existing, ok := already.ExistingCollector.(*prometheus.CounterVec); ok {
				return existing
			}
		}
		panic(err)
	}
	return counter
}
