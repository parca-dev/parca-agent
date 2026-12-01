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
	"strconv"
	"time"

	lru "github.com/elastic/go-freelru"
	"github.com/prometheus/prometheus/model/labels"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/otel/attribute"
	oteltrace "go.opentelemetry.io/otel/trace"

	"github.com/parca-dev/parca-agent/reporter/metadata"
	"github.com/parca-dev/parca-agent/reporter/processlabels"
)

// Attribute keys, matching what upstream's OTLP reporter emits. They are the
// join keys the debuginfo pipeline symbolizes on, so they are spelled out here
// rather than pulled from semconv, where a bump could rename one silently.
const (
	attrBuildIDGNU      = "process.executable.build_id.gnu"
	attrBuildIDGo       = "process.executable.build_id.go"
	attrBuildIDHtlhash  = "process.executable.build_id.htlhash"
	profileFrameTypeKey = "profile.frame.type"

	attrThreadName = "thread.name"
	attrThreadID   = "thread.id"
	attrCPUNumber  = "cpu.logical_number"

	// semconvSchemaURL is shared with GPU metrics; see processlabels.
	semconvSchemaURL = processlabels.SchemaURL

	// attrProcessLabelPrefix namespaces parca-agent's per-sample labels.
	// Upstream uses the same prefix for custom labels, so both land in one
	// namespace a collector can filter on.
	attrProcessLabelPrefix = "process.context.label."

	attrServiceName    = processlabels.AttrServiceName
	attrProcessPID     = processlabels.AttrProcessPID
	attrProcessExePath = processlabels.AttrProcessExePath
	attrContainerID    = processlabels.AttrContainerID
	attrHostName       = processlabels.AttrHostName
	attrK8sNodeName    = processlabels.AttrK8sNodeName
	attrProcessExeName = processlabels.AttrProcessExeName
)

// sampleType names one profile's value axis. pprofile.Profile carries exactly
// one SampleType, so each distinct type becomes its own Profile within a
// resource -- which is why memory, with four value axes, needs four.
type sampleType struct {
	Type string
	Unit string

	PeriodType string
	PeriodUnit string
	Period     int64
}

// Sample types, one per origin; memory's are in memoryprofile.go. Names follow
// upstream's OTLP reporter where it has one, and the arrow backends where it
// does not (GPU and memory, which upstream cannot represent). The vocabulary
// is therefore mixed: off-CPU is "wallclock" on arrow and "off_cpu" here, and
// a query written against one backend will not match the other.
func cpuSampleType(samplesPerSecond int64) sampleType {
	period := int64(0)
	if samplesPerSecond > 0 {
		period = 1e9 / samplesPerSecond
	}
	return sampleType{
		Type: "samples", Unit: "count",
		PeriodType: "cpu", PeriodUnit: "nanoseconds", Period: period,
	}
}

var (
	offCPUSampleType = sampleType{Type: "off_cpu", Unit: "nanoseconds"}
	probeSampleType  = sampleType{Type: "events", Unit: "count"}

	gpuKernelSampleType = sampleType{
		Type: "gpu_kernel_time", Unit: "nanoseconds",
		PeriodType: "gpu_kernel_time", PeriodUnit: "nanoseconds", Period: 1,
	}
	// Host time blocked in CUDA API calls; see parca_reporter.go.
	cudaBlockingSampleType = sampleType{
		Type: "cuda_blocking_time", Unit: "nanoseconds",
		PeriodType: "cuda_blocking_time", PeriodUnit: "nanoseconds", Period: 1,
	}
	gpuMergedSampleType = sampleType{
		Type: "gpu_time", Unit: "nanoseconds",
		PeriodType: "gpu_time", PeriodUnit: "nanoseconds", Period: 1,
	}
)

// parcagpuSampleTypes are the profiles parcagpu produces. They, and no other
// profile of the process, carry the parcagpu version.
var parcagpuSampleTypes = map[string]bool{
	gpuKernelSampleType.Type:    true,
	gpuMergedSampleType.Type:    true,
	cudaBlockingSampleType.Type: true,
	"gpu_pcsample":              true,
}

// parcagpuVersion returns the version of the parcagpu library pid has
// attached, or "".
func parcagpuVersion(pid int64) string {
	return gpu.ParcagpuVersion(libpf.PID(pid))
}

func gpuPCSampleType(nsPerSample int64) sampleType {
	return sampleType{
		Type: "gpu_pcsample", Unit: "count",
		PeriodType: "gpu_pcsample", PeriodUnit: "nanoseconds", Period: nsPerSample,
	}
}

// sampleData is one row to emit: a stack, a value, a timestamp, and the
// per-sample attributes.
type sampleData struct {
	Frames    libpf.Frames
	TraceHash libpf.TraceHash
	Timestamp uint64
	Value     int64
	TraceID   libpf.TraceID
	SpanID    libpf.SpanID

	// SampleLabels are the per-sample labels (cpu, thread_id, thread_name).
	SampleLabels labels.Labels
	// CustomLabels are the trace's own custom labels.
	CustomLabels map[libpf.String]libpf.String
	// ExtraAttrs are literal key/value attributes the caller wants on this
	// sample, used for the gpu_view marker.
	ExtraAttrs map[string]string

	// Memory samples synthesize frames whose build ID and executable path
	// are stashed on the frame rather than reachable through a mapping.
	// See classifyMemoryFrame.
	SyntheticMemoryFrames bool
	MemoryBuildID         string
	MemoryExecPath        string

	// Snapshot marks a value read at one instant rather than accumulated
	// over the flush window, such as an OOM heap profile. Its profile gets
	// Timestamp as its time, a zero duration, and no per-sample timestamps.
	Snapshot bool
}

// pprofileBuilder accumulates samples across a flush interval and renders them
// as one OTLP ProfilesData.
//
// The dictionary is global to the request, so interning happens once here no
// matter how many resources or sample types the batch spans. The maps index
// into its tables; upstream's orderedset does the same job but is internal.
type pprofileBuilder struct {
	profiles pprofile.Profiles
	dict     pprofile.ProfilesDictionary

	strings   map[string]int32
	functions map[FunctionV2]int32
	mappings  map[mappingKey]int32
	locations map[locationKey]int32
	stacks    map[stackKey]int32
	attrs     map[attrKey]int32
	links     map[linkKey]int32

	// Match upstream's process identity key, not service names or mutable
	// resource attributes. Each carries its own per-sample-type Profile index.
	resources map[samples.ResourceKey]*resourceProfileSet

	// stackScratch collects one stack's location indices so they can be
	// appended in a single call rather than one per frame. Never aliased by
	// the dictionary, which copies on Append.
	stackScratch []int32

	executables *lru.SyncedLRU[libpf.FileID, metadata.ExecInfo]
	nodeName    string
	// inKubernetes gates k8s.node.name: off a cluster the node name is just
	// the hostname, which host.name already carries.
	inKubernetes   bool
	sampleCount    int
	externalLabels map[string]string
	// parcagpuVersion returns the parcagpu version a process runs, for its
	// GPU profiles; a test seam over gpu.ParcagpuVersion.
	parcagpuVersion func(pid int64) string

	// minTimestamp and maxTimestamp bound the sample timestamps actually in
	// the batch. The flush window the caller passes to Build is when the
	// exporter ran, not when the kernel took the samples, and a sample read
	// from the perf buffer can predate it by tens of milliseconds. OTLP
	// requires every timestamp to fall inside the profile's own window, so
	// Build widens that window to whatever the samples need. Zero means "no
	// samples yet", which is safe because a real timestamp is never 0.
	minTimestamp uint64
	maxTimestamp uint64
}

type resourceProfileSet struct {
	scope    pprofile.ScopeProfiles
	byType   map[profileKey]pprofile.Profile
	attrs    pcommon.Map
	resource resourceLabels
}

type profileKey struct {
	sampleType
	snapshot bool
}

type mappingKey struct {
	filename    string
	hashBuildID string
	gnuBuildID  string
	goBuildID   string
}

type locationKey struct {
	mappingIndex int32
	address      uint64
	frameType    string
	functionIdx  int32
	hasFunction  bool
	line         uint64
	column       uint64
}

type stackKey struct {
	hash libpf.TraceHash
	// synthetic distinguishes a memory stack from a sampling stack that
	// happens to hash the same; they classify frames differently.
	synthetic bool
}

type attrKey struct {
	key   string
	value string
	// isInt keeps a string "42" and an integer 42 in separate table entries.
	// Without it the two share a cache slot and whichever arrives first
	// decides the type on the wire.
	isInt bool
}

type linkKey struct {
	traceID libpf.TraceID
	spanID  libpf.SpanID
}

func newPprofileBuilder(executables *lru.SyncedLRU[libpf.FileID, metadata.ExecInfo], nodeName string, inKubernetes bool, externalLabels map[string]string) *pprofileBuilder {
	b := &pprofileBuilder{
		executables: executables, nodeName: nodeName, inKubernetes: inKubernetes, externalLabels: externalLabels,
		parcagpuVersion: parcagpuVersion,
	}
	b.reset()
	return b
}

// reset starts a fresh batch. Called after every flush, so the dictionary does
// not grow without bound across the process lifetime.
func (b *pprofileBuilder) reset() {
	b.profiles = pprofile.NewProfiles()
	b.dict = b.profiles.Dictionary()
	b.strings = make(map[string]int32)
	b.functions = make(map[FunctionV2]int32)
	b.mappings = make(map[mappingKey]int32)
	b.locations = make(map[locationKey]int32)
	b.stacks = make(map[stackKey]int32)
	b.attrs = make(map[attrKey]int32)
	b.links = make(map[linkKey]int32)
	b.resources = make(map[samples.ResourceKey]*resourceProfileSet)
	b.sampleCount = 0

	b.minTimestamp = 0
	b.maxTimestamp = 0

	// Every OTLP profiles dictionary table reserves index 0 for a zero value,
	// so that an index of 0 reads as "unset" rather than as a reference to the
	// first real entry. Reserving them here is what keeps the whole batch
	// conformant: the intern maps are consulted only afterwards, so they never
	// hand out index 0, and the sentinels cost one entry per table per flush.
	//
	// Checked by github.com/open-telemetry/sig-profiling/profcheck, which
	// rejects a table whose [0] is not the zero value and refuses an empty one
	// outright ("empty table, must have at least zero value entry").
	b.internString("")
	b.dict.MappingTable().AppendEmpty()
	b.dict.LocationTable().AppendEmpty()
	b.dict.FunctionTable().AppendEmpty()
	b.dict.StackTable().AppendEmpty()
	// attribute_table[0] only has to carry zero key and unit indices, which is
	// what an empty entry already is.
	b.dict.AttributeTable().AppendEmpty()
	// Keep the reserved link strictly empty: profcheck compares it against
	// a bare Link{}, not 16/8 zero-filled IDs.
	b.dict.LinkTable().AppendEmpty()
}

func (b *pprofileBuilder) internString(s string) int32 {
	if idx, ok := b.strings[s]; ok {
		return idx
	}
	idx := int32(b.dict.StringTable().Len())
	b.dict.StringTable().Append(s)
	b.strings[s] = idx
	return idx
}

// appendAttr interns one string attribute and appends its index to attrs.
// Empty values are skipped: an absent attribute is cheaper than an empty one,
// and it matches what upstream does.
func (b *pprofileBuilder) appendAttr(attrs pcommon.Int32Slice, key, value string) {
	if value == "" {
		return
	}
	k := attrKey{key: key, value: value}
	if idx, ok := b.attrs[k]; ok {
		attrs.Append(idx)
		return
	}
	idx := int32(b.dict.AttributeTable().Len())
	a := b.dict.AttributeTable().AppendEmpty()
	a.SetKeyStrindex(b.internString(key))
	a.Value().SetStr(value)
	b.attrs[k] = idx
	attrs.Append(idx)
}

// appendParsedIntAttr emits a value the label pipeline has already formatted as
// a decimal string. The round trip is the cost of routing per-sample values
// through Prometheus labels for the arrow writers' benefit; it goes away when
// enrichment produces typed attributes. A value that will not parse is emitted
// as a string rather than dropped, since a relabel rule can rewrite these.
func (b *pprofileBuilder) appendParsedIntAttr(attrs pcommon.Int32Slice, key, value string) {
	if n, err := strconv.ParseInt(value, 10, 64); err == nil {
		b.appendIntAttr(attrs, key, n)
		return
	}
	b.appendAttr(attrs, key, value)
}

// appendIntAttr is appendAttr for the attributes semconv types as integers.
// Emitting those as strings is not a cosmetic difference: a consumer that reads
// thread.id as an int either errors or drops the attribute.
func (b *pprofileBuilder) appendIntAttr(attrs pcommon.Int32Slice, key string, value int64) {
	k := attrKey{key: key, value: strconv.FormatInt(value, 10), isInt: true}
	if idx, ok := b.attrs[k]; ok {
		attrs.Append(idx)
		return
	}
	idx := int32(b.dict.AttributeTable().Len())
	a := b.dict.AttributeTable().AppendEmpty()
	a.SetKeyStrindex(b.internString(key))
	a.Value().SetInt(value)
	b.attrs[k] = idx
	attrs.Append(idx)
}

func (b *pprofileBuilder) internFunction(fn FunctionV2) int32 {
	if idx, ok := b.functions[fn]; ok {
		return idx
	}
	idx := int32(b.dict.FunctionTable().Len())
	f := b.dict.FunctionTable().AppendEmpty()
	f.SetNameStrindex(b.internString(fn.SystemName))
	f.SetSystemNameStrindex(b.internString(fn.SystemName))
	f.SetFilenameStrindex(b.internString(fn.Filename))
	f.SetStartLine(int64(fn.StartLine))
	b.functions[fn] = idx
	return idx
}

func (b *pprofileBuilder) internMapping(k mappingKey) int32 {
	if idx, ok := b.mappings[k]; ok {
		return idx
	}
	idx := int32(b.dict.MappingTable().Len())
	m := b.dict.MappingTable().AppendEmpty()
	m.SetFilenameStrindex(b.internString(k.filename))

	// Both the typed build IDs when known and the htlhash fallback, so a
	// backend keying on either one finds it.
	b.appendAttr(m.AttributeIndices(), attrBuildIDGNU, k.gnuBuildID)
	b.appendAttr(m.AttributeIndices(), attrBuildIDGo, k.goBuildID)
	b.appendAttr(m.AttributeIndices(), attrBuildIDHtlhash, k.hashBuildID)

	b.mappings[k] = idx
	return idx
}

func (b *pprofileBuilder) internLocation(fi frameInfo) int32 {
	mappingIdx := int32(-1)
	if fi.HasMappingFile || fi.BuildID != "" {
		mappingIdx = b.internMapping(mappingKey{
			filename:    fi.MappingFile,
			hashBuildID: fi.HashBuildID,
			gnuBuildID:  fi.GNUBuildID,
			goBuildID:   fi.GoBuildID,
		})
	}

	functionIdx := int32(-1)
	if fi.HasFunction {
		functionIdx = b.internFunction(fi.Function)
	}

	key := locationKey{
		mappingIndex: mappingIdx,
		address:      fi.Address,
		frameType:    fi.FrameType,
		functionIdx:  functionIdx,
		hasFunction:  fi.HasFunction,
		line:         fi.Line,
		column:       fi.Column,
	}
	if idx, ok := b.locations[key]; ok {
		return idx
	}

	idx := int32(b.dict.LocationTable().Len())
	loc := b.dict.LocationTable().AppendEmpty()
	loc.SetAddress(fi.Address)
	if mappingIdx >= 0 {
		loc.SetMappingIndex(mappingIdx)
	}
	if fi.HasFunction {
		line := loc.Lines().AppendEmpty()
		line.SetFunctionIndex(functionIdx)
		line.SetLine(int64(fi.Line))
		line.SetColumn(int64(fi.Column))
	}
	b.appendAttr(loc.AttributeIndices(), profileFrameTypeKey, fi.FrameType)

	b.locations[key] = idx
	return idx
}

func (b *pprofileBuilder) internStack(s sampleData) int32 {
	key := stackKey{hash: s.TraceHash, synthetic: s.SyntheticMemoryFrames}
	if idx, ok := b.stacks[key]; ok {
		return idx
	}

	idx := int32(b.dict.StackTable().Len())
	stack := b.dict.StackTable().AppendEmpty()

	b.stackScratch = b.stackScratch[:0]
	for _, uf := range s.Frames {
		frame := uf.Value()
		var fi frameInfo
		if s.SyntheticMemoryFrames {
			fi = classifyMemoryFrame(frame, s.MemoryBuildID, s.MemoryExecPath)
		} else {
			fi = classifyFrame(frame, b.executables)
		}
		b.stackScratch = append(b.stackScratch, b.internLocation(fi))
	}
	stack.LocationIndices().EnsureCapacity(len(b.stackScratch))
	stack.LocationIndices().Append(b.stackScratch...)

	b.stacks[key] = idx
	return idx
}

// resourceLabels is the process-invariant half of a sample's attribution. It
// becomes an OTLP Resource, so every sample from the same process shares one.
type resourceLabels struct {
	Labels labels.Labels

	PID            int64
	ExecutablePath string
	ContainerID    string
	ResourceAttrs  attribute.Set

	// Resolved marks Labels and ResourceAttrs as the profiler's current
	// snapshot for the process. Only resolved samples replace a resource's
	// snapshot; others, such as oomprof's memory traces, join the process's
	// resource without clearing the service.name the tracer resolved for it.
	Resolved bool
}

func (b *pprofileBuilder) resourceFor(res resourceLabels) *resourceProfileSet {
	key := samples.ResourceKey{
		PID:            res.PID,
		ExecutablePath: libpf.Intern(res.ExecutablePath),
		ContainerID:    libpf.Intern(res.ContainerID),
	}
	if rp, ok := b.resources[key]; ok {
		// The latest snapshot, even an empty one, applies to the entire
		// interval, just as in upstream's baseReporter. A sample without a
		// snapshot leaves it alone.
		if res.Resolved || !rp.resource.Resolved {
			rp.resource = res
		}
		return rp
	}

	resProfiles := b.profiles.ResourceProfiles().AppendEmpty()
	resProfiles.SetSchemaUrl(semconvSchemaURL)

	scope := resProfiles.ScopeProfiles().AppendEmpty()
	scope.SetSchemaUrl(semconvSchemaURL)
	scope.Scope().SetName("parca-agent")

	rp := &resourceProfileSet{
		scope: scope, byType: make(map[profileKey]pprofile.Profile),
		attrs: resProfiles.Resource().Attributes(), resource: res,
	}
	b.resources[key] = rp
	return rp
}

func (b *pprofileBuilder) profileFor(rp *resourceProfileSet, st sampleType, s sampleData) pprofile.Profile {
	key := profileKey{sampleType: st, snapshot: s.Snapshot}
	if p, ok := rp.byType[key]; ok {
		return p
	}

	p := rp.scope.Profiles().AppendEmpty()
	p.SampleType().SetTypeStrindex(b.internString(st.Type))
	p.SampleType().SetUnitStrindex(b.internString(st.Unit))
	if st.PeriodType != "" {
		p.PeriodType().SetTypeStrindex(b.internString(st.PeriodType))
		p.PeriodType().SetUnitStrindex(b.internString(st.PeriodUnit))
	}
	if st.Period != 0 {
		p.SetPeriod(st.Period)
	}

	if s.Snapshot {
		p.SetTime(pcommon.Timestamp(s.Timestamp))
	}
	// A profile-level attribute, not a resource one: the process's CPU and
	// off-CPU profiles share its resource and are not parcagpu's.
	if parcagpuSampleTypes[st.Type] {
		b.appendAttr(p.AttributeIndices(), processlabels.AttrParcagpuVersion, b.parcagpuVersion(rp.resource.PID))
	}

	rp.byType[key] = p
	return p
}

// AddSample records one sample. Not safe for concurrent use; the reporter holds
// a mutex around it.
func (b *pprofileBuilder) AddSample(res resourceLabels, st sampleType, s sampleData) {
	rp := b.resourceFor(res)
	profile := b.profileFor(rp, st, s)

	stackIdx := b.internStack(s)

	sample := profile.Samples().AppendEmpty()
	sample.SetStackIndex(stackIdx)
	if !s.Snapshot {
		sample.TimestampsUnixNano().Append(s.Timestamp)
		if b.minTimestamp == 0 || s.Timestamp < b.minTimestamp {
			b.minTimestamp = s.Timestamp
		}
		if s.Timestamp > b.maxTimestamp {
			b.maxTimestamp = s.Timestamp
		}
	}
	// One value per timestamp, matching the profile's single SampleType.
	sample.Values().Append(s.Value)

	// Prefer a complete metadata context. Otherwise parse both custom labels
	// as one pair, never combining IDs from different sources. The OTel
	// parsers return zero IDs for malformed, wrong-length or all-zero values.
	key := linkKey{traceID: s.TraceID, spanID: s.SpanID}
	if key.traceID == libpf.InvalidTraceID || key.spanID == libpf.InvalidSpanID {
		traceID, _ := oteltrace.TraceIDFromHex(s.CustomLabels[libpf.Intern("otel.trace_id")].String())
		spanID, _ := oteltrace.SpanIDFromHex(s.CustomLabels[libpf.Intern("otel.span_id")].String())
		key = linkKey{traceID: libpf.TraceID(traceID), spanID: libpf.SpanID(spanID)}
	}
	if key.traceID != libpf.InvalidTraceID && key.spanID != libpf.InvalidSpanID {
		idx, ok := b.links[key]
		if !ok {
			idx = int32(b.dict.LinkTable().Len())
			link := b.dict.LinkTable().AppendEmpty()
			link.SetTraceID(pcommon.TraceID(key.traceID))
			link.SetSpanID(pcommon.SpanID(key.spanID))
			b.links[key] = idx
		}
		sample.SetLinkIndex(idx)
	}

	attrs := sample.AttributeIndices()
	s.SampleLabels.Range(func(l labels.Label) {
		// The per-sample labels carry a semconv attribute of their own;
		// sampleLabeler owns which ones and how they are typed. Anything
		// else a relabel rule produced lands in parca-agent's namespace.
		spec, ok := sampleLabelSpecByName[l.Name]
		switch {
		case ok && spec.isInt:
			b.appendParsedIntAttr(attrs, spec.attr, l.Value)
		case ok:
			b.appendAttr(attrs, spec.attr, l.Value)
		default:
			b.appendAttr(attrs, attrProcessLabelPrefix+l.Name, l.Value)
		}
	})
	for k, v := range s.CustomLabels {
		b.appendAttr(attrs, attrProcessLabelPrefix+k.String(), v.String())
	}
	for k, v := range s.ExtraAttrs {
		b.appendAttr(attrs, attrProcessLabelPrefix+k, v)
	}

	b.sampleCount++
}

// SampleCount reports how many samples the current batch holds, so the caller
// can skip an empty export.
func (b *pprofileBuilder) SampleCount() int { return b.sampleCount }

// Build stamps the collection window onto every profile and hands over the
// batch, leaving the builder empty for the next interval.
func (b *pprofileBuilder) Build(start, end time.Time) pprofile.Profiles {
	// Widen the window to cover every sample in the batch. OTLP requires each
	// timestamps_unix_nano to satisfy time <= ts < time + duration, and the
	// flush window alone does not: samples are stamped when the kernel took
	// them, so the earliest can sit before start, and the latest can land on
	// or after end. The end is exclusive, hence the +1.
	from := uint64(start.UnixNano())
	to := uint64(end.UnixNano())
	if b.minTimestamp != 0 && b.minTimestamp < from {
		from = b.minTimestamp
	}
	if b.maxTimestamp >= to {
		to = b.maxTimestamp + 1
	}
	duration := to - from
	for _, rp := range b.resources {
		res := rp.resource
		processlabels.PutProcessAttributes(rp.attrs, processlabels.Process{
			Labels:         res.Labels,
			PID:            res.PID,
			ExecutablePath: res.ExecutablePath,
			ContainerID:    res.ContainerID,
			ResourceAttrs:  res.ResourceAttrs,
		}, b.nodeName, b.inKubernetes)
		processlabels.PutExternalAttributes(rp.attrs, b.externalLabels)
		for key, p := range rp.byType {
			if key.snapshot {
				continue
			}
			p.SetTime(pcommon.Timestamp(from))
			p.SetDurationNano(duration)
		}
	}

	out := b.profiles
	b.reset()
	return out
}

// classifyMemoryFrame handles the synthetic frames ReportMemoryTraces builds.
// Those stash the build ID and executable path in FunctionName and SourceFile
// because there is no mapping to hang them on, so classifyFrame would emit a
// function literally named after a build ID.
func classifyMemoryFrame(frame libpf.Frame, buildID, execPath string) frameInfo {
	return frameInfo{
		FrameType:      libpf.NativeFrame.String(),
		Address:        uint64(frame.AddressOrLineno),
		MappingFile:    execPath,
		HasMappingFile: execPath != "",
		BuildID:        buildID,
		GNUBuildID:     buildID,
		// No function: memory frames are symbolized server-side from the
		// build ID and address, exactly like sampled native frames.
	}
}
