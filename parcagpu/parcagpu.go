// Package parcagpu reads GPU events from the eBPF profiler's cupti_events
// ringbuf, marries them with symbolized CUDA stack traces from the profiler's
// interpreter/gpu package, and reports the completed traces directly via a
// TraceReporter. CUDA stack traces from the profiler are diverted into the
// GPU fixer via a Wrap'd reporter that the tracer is configured with as its
// TraceReporter.
//
// Every event in the ringbuf begins with a u32 event_type discriminator at
// offset 0; the reader loop dispatches by tag to handlers for kernel timing,
// cubin-loaded notifications, PC samples, stall-reason maps, and BPF errors.
package parcagpu

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/parca-dev/parca-agent/internal/log"

	"go.opentelemetry.io/ebpf-profiler/interpreter/gpu"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/tracer"
	"go.opentelemetry.io/otel/attribute"
)

// Wrap returns a TraceReporter that intercepts CUDA-origin traces, runs them
// through the GPU fixer, and forwards the resulting completed traces (zero or
// more per input) to inner. CUDA blocking-call traces are labeled with their
// API call and forwarded. Other traces are forwarded to inner unchanged.
// Pair with Start to drain the cupti_events ringbuf for kernel-timing,
// cubin-loaded, PC-sample, and stall-reason events. procs, if not nil, hears
// of each CUDA trace's process as kernel activity: these arrive as kernels
// are launched, unlike kernel timing, which comes when CUPTI flushes.
func Wrap(inner reporter.TraceReporter, procs GPUProcesses) reporter.TraceReporter {
	return &cudaReporter{inner: inner, procs: procs}
}

type cudaReporter struct {
	inner reporter.TraceReporter
	procs GPUProcesses
}

// ReportTraceEvent diverts CUDA traces post-symbolization. Any traces
// InterceptTrace returns as already-complete (graph launches, or single
// launches whose timing arrived early) are reported here directly; traces
// awaiting timing are retained in the fixer and emitted later from
// Start's processBatch via AddTimes.
func (c *cudaReporter) ReportTraceEvent(trace *libpf.Trace,
	meta *samples.TraceEventMeta,
) error {
	if meta.ProfileType == gpu.ProfileTypeCudaBlocking {
		// Complete as it comes: label it with the CUDA API call.
		gpu.DecorateBlockingTrace(trace, meta)
		return c.inner.ReportTraceEvent(trace, meta)
	}
	if meta.ProfileType != gpu.ProfileTypeCuda {
		return c.inner.ReportTraceEvent(trace, meta)
	}
	if c.procs != nil {
		c.procs.KernelActivity(int(meta.PID), meta.ResourceAttrs)
	}
	outputs := gpu.InterceptTrace(trace, meta)
	for i := range outputs {
		if err := c.inner.ReportTraceEvent(outputs[i].Trace, outputs[i].Meta); err != nil {
			log.Errorf("[parcagpu] failed to report CUDA trace: %v", err)
		}
	}
	return nil
}

// GPUProcesses hears which processes use GPUs.
type GPUProcesses interface {
	// GPUProcess: pid has set up a GPU (a gpu_config event).
	GPUProcess(pid int)
	// KernelActivity: pid launched or ran kernels (a CUDA launch trace or a
	// kernel timing event). res is the resource the profiler resolved for
	// the trace, empty for a kernel timing event.
	KernelActivity(pid int, res attribute.Set)
}

// Start drains the cupti_events ringbuf. NVTX events go to nvtxRep (see
// NvtxTracer); pass nil to drop them. procs, if not nil, hears about GPU
// processes. Kernel execution counts go to kernelStats (see
// KernelStatsProducer); pass nil to drop them.
func Start(ctx context.Context, tr *tracer.Tracer,
	rep reporter.TraceReporter, exeRep reporter.ExecutableReporter,
	nvtxRep reporter.NvtxReporter, procs GPUProcesses, kernelStats KernelStatsSink,
) {
	cuptiEvents := tr.GetEbpfMaps()["cupti_events"]
	if cuptiEvents == nil {
		log.Warn("[cuda] cupti_events map not present; GPU profiling disabled")
		return
	}

	eventReader, err := ringbuf.NewReader(cuptiEvents)
	if err != nil {
		log.Fatalf("Failed to open cupti_events ringbuf: %v", err)
	}

	var lostEventsCount, readErrorCount, noDataCount atomic.Uint64
	var cubinCount, pcSampleCount, stallMapCount, errorCount, unknownCount atomic.Uint64
	var nvtxCount, nvtxNameCount, kernelStatsCount, cubinUnloadCount atomic.Uint64

	// processBatch processes a batch of kernel timing events and reports completed traces.
	processBatch := func(batch []gpu.CuptiKernelEvent) {
		outputs := gpu.AddTimes(batch)
		for i := range outputs {
			if err := rep.ReportTraceEvent(outputs[i].Trace, outputs[i].Meta); err != nil {
				log.Errorf("[parcagpu] failed to report CUDA trace: %v", err)
			}
		}
	}

	const batchSize = 100
	const batchFlushInterval = 2 * time.Second
	go func() {
		var rec ringbuf.Record
		batch := make([]gpu.CuptiKernelEvent, 0, batchSize)

		// flushBatch is also used on a timer and on shutdown: kernel timing
		// events arrive in bursts (CUPTI mostly flushes at process exit, see
		// cupti.cpp's outstandingEvents flush), and this batch is shared
		// across every traced PID, so without a timeout a partial batch can
		// sit for minutes waiting for unrelated traffic to top it up to
		// batchSize.
		flushBatch := func() {
			if len(batch) == 0 {
				return
			}
			go processBatch(batch)
			batch = make([]gpu.CuptiKernelEvent, 0, batchSize)
		}

		logTicker := time.NewTicker(5 * time.Second)
		defer logTicker.Stop()

		clearTicker := time.NewTicker(2 * time.Second)
		defer clearTicker.Stop()

		flushTicker := time.NewTicker(batchFlushInterval)
		defer flushTicker.Stop()

		for {
			select {
			case <-flushTicker.C:
				flushBatch()
			case <-logTicker.C:
				lost := lostEventsCount.Swap(0)
				readErr := readErrorCount.Swap(0)
				noData := noDataCount.Swap(0)
				cubin := cubinCount.Swap(0)
				pcs := pcSampleCount.Swap(0)
				stall := stallMapCount.Swap(0)
				errs := errorCount.Swap(0)
				unknown := unknownCount.Swap(0)
				if lost > 0 || readErr > 0 || noData > 0 || unknown > 0 {
					log.Warnf("[cuda] cupti_events reader: lost=%d readErrors=%d noData=%d unknown=%d",
						lost, readErr, noData, unknown)
				}
				nvtx := nvtxCount.Swap(0)
				nvtxName := nvtxNameCount.Swap(0)
				ks := kernelStatsCount.Swap(0)
				unload := cubinUnloadCount.Swap(0)
				if cubin > 0 || pcs > 0 || stall > 0 || errs > 0 || nvtx > 0 || nvtxName > 0 || ks > 0 || unload > 0 {
					log.Debugf("[cuda] cupti_events: cubin=%d cubinUnload=%d pcSample=%d stallMap=%d errors=%d nvtx=%d nvtxName=%d kernelStats=%d",
						cubin, unload, pcs, stall, errs, nvtx, nvtxName, ks)
				}
			case <-clearTicker.C:
				// Periodically clean up all GPU trace fixers and report metrics.
				// MaybeClearAll returns metrics for the caller to report via AddSlice,
				// avoiding duplicate-metric warnings from the metrics system.
				metrics.AddSlice(gpu.MaybeClearAll())
			case <-ctx.Done():
				flushBatch()
				eventReader.Close()
				return
			default:
				if err := eventReader.ReadInto(&rec); err != nil {
					if errors.Is(err, ringbuf.ErrClosed) {
						return
					}
					readErrorCount.Add(1)
					continue
				}
				// Ringbuf has no per-record LostSamples -- the producer drops
				// directly when reserve fails.
				if len(rec.RawSample) < 4 {
					noDataCount.Add(1)
					continue
				}

				// Peek the event_type discriminator at offset 0.
				eventType := binary.NativeEndian.Uint32(rec.RawSample[:4])
				switch eventType {
				case gpu.EventTypeKernel:
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiKernelEvent{})) {
						noDataCount.Add(1)
						continue
					}
					ev := (*gpu.CuptiKernelEvent)(unsafe.Pointer(&rec.RawSample[0]))
					// Read the kernel name from process memory now, while the
					// process is still alive (activity records mostly arrive in
					// its exit flush); AddTimes then hits the cache.
					gpu.ResolveKernelName(libpf.PID(ev.Pid), ev.NamePtr)
					batch = append(batch, *ev)
					if procs != nil {
						procs.KernelActivity(int(ev.Pid), attribute.Set{})
					}
					if len(batch) >= batchSize {
						flushBatch()
					}
				case gpu.EventTypeCubinLoaded:
					cubinCount.Add(1)
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiCubinEvent{})) {
						noDataCount.Add(1)
						continue
					}
					ev := (*gpu.CuptiCubinEvent)(unsafe.Pointer(&rec.RawSample[0]))
					// Track here, in ringbuf order with cubin_unloaded, not
					// in the goroutine: a process's load must be recorded
					// before its unload is handled.
					gpu.TrackCubinLoad(ev)
					go handleCubinLoaded(*ev, "", exeRep)
				case gpu.EventTypeCubinLoadedFile:
					cubinCount.Add(1)
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiCubinFileEvent{})) {
						noDataCount.Add(1)
						continue
					}
					ev := (*gpu.CuptiCubinFileEvent)(unsafe.Pointer(&rec.RawSample[0]))
					gpu.TrackCubinLoad(&ev.CuptiCubinEvent)
					// Copy the string before the ringbuf reader reuses RawSample.
					go handleCubinLoaded(ev.CuptiCubinEvent, nullTerm(ev.Path[:]), exeRep)
				case gpu.EventTypePCSample:
					pcSampleCount.Add(1)
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiPCSampleEvent{})) {
						noDataCount.Add(1)
						continue
					}
					ev := *(*gpu.CuptiPCSampleEvent)(unsafe.Pointer(&rec.RawSample[0]))
					gpu.ResolveKernelName(libpf.PID(ev.Pid), ev.Data.FunctionNamePtr)
					go gpu.HandlePCSample(&ev, rep)
				case gpu.EventTypeStallReasonMap:
					stallMapCount.Add(1)
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiStallReasonMapEvent{})) {
						noDataCount.Add(1)
						continue
					}
					ev := (*gpu.CuptiStallReasonMapEvent)(unsafe.Pointer(&rec.RawSample[0]))
					count := ev.Count
					if count > 64 {
						count = 64
					}
					names := make([]libpf.String, count)
					for i := uint32(0); i < count; i++ {
						names[i] = libpf.Intern(nullTerm(ev.Names[i][:]))
					}
					gpu.StoreStallReasonMap(ev.Pid, names)
				case gpu.EventTypeError:
					errorCount.Add(1)
					if len(rec.RawSample) >= int(unsafe.Sizeof(gpu.CuptiErrorEvent{})) {
						ev := (*gpu.CuptiErrorEvent)(unsafe.Pointer(&rec.RawSample[0]))
						msg := nullTerm(ev.Message[:])
						comp := nullTerm(ev.Component[:])
						log.Warnf("[cuda] BPF error event: pid=%d code=%d component=%q msg=%q",
							ev.Pid, ev.Code, comp, msg)
					}
				case gpu.EventTypeGpuConfig:
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiGpuConfigEvent{})) {
						noDataCount.Add(1)
						continue
					}
					ev := (*gpu.CuptiGpuConfigEvent)(unsafe.Pointer(&rec.RawSample[0]))
					gpu.HandleGpuConfigEvent(ev)
					if procs != nil {
						procs.GPUProcess(int(ev.Pid))
					}
				case gpu.EventTypeNvtx:
					nvtxCount.Add(1)
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiNvtxEvent{})) {
						noDataCount.Add(1)
						continue
					}
					// Handled inline: ranges pair up only if a thread's events
					// arrive in order. nvtxRep copies what it keeps, and only
					// queues, so this doesn't stall the reader.
					ev := (*gpu.CuptiNvtxEvent)(unsafe.Pointer(&rec.RawSample[0]))
					msg := rec.RawSample[unsafe.Sizeof(gpu.CuptiNvtxEvent{}):]
					gpu.HandleNvtxEvent(ev, msg, nvtxRep)
				case gpu.EventTypeNvtxName:
					nvtxNameCount.Add(1)
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiNvtxNameEvent{})) {
						noDataCount.Add(1)
						continue
					}
					ev := (*gpu.CuptiNvtxNameEvent)(unsafe.Pointer(&rec.RawSample[0]))
					gpu.HandleNvtxResourceName(ev, nvtxRep)
				case gpu.EventTypeKernelStats:
					kernelStatsCount.Add(1)
					if kernelStats == nil {
						continue
					}
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiKernelStatsEvent{})) {
						noDataCount.Add(1)
						continue
					}
					ev := (*gpu.CuptiKernelStatsEvent)(unsafe.Pointer(&rec.RawSample[0]))
					// Newer shims send CUPTI's name pointer (resolved from
					// process memory here, while the process is alive); older
					// ones send the name inline.
					name := gpu.KernelStatsName(ev,
						rec.RawSample[unsafe.Sizeof(gpu.CuptiKernelStatsEvent{}):]).String()
					kernelStats.AddKernelStats(ev, name)
				case gpu.EventTypeDeviceInfo:
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiDeviceInfoEvent{})) {
						noDataCount.Add(1)
						continue
					}
					// Maps the process's CUDA ordinal to the GPU's UUID, which
					// kernel stats export as hw.id. parcagpu replays it with
					// the other metadata, so a late attach still gets it.
					gpu.HandleDeviceInfoEvent((*gpu.CuptiDeviceInfoEvent)(unsafe.Pointer(&rec.RawSample[0])))
				case gpu.EventTypeCubinUnloaded:
					cubinUnloadCount.Add(1)
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiCubinUnloadedEvent{})) {
						noDataCount.Add(1)
						continue
					}
					// The process unloaded its last module with this CRC. The
					// cubin is dropped once no process holds it and a grace
					// period for in-flight samples has passed (MaybeClearAll).
					gpu.HandleCubinUnloadedEvent((*gpu.CuptiCubinUnloadedEvent)(unsafe.Pointer(&rec.RawSample[0])))
				case gpu.EventTypeLog:
					if len(rec.RawSample) < int(unsafe.Sizeof(gpu.CuptiLogEvent{})) {
						noDataCount.Add(1)
						continue
					}
					// parcagpu's own log records, at their level. Records
					// replayed to a late-attaching agent are deduplicated.
					gpu.HandleLogEvent((*gpu.CuptiLogEvent)(unsafe.Pointer(&rec.RawSample[0])))
				default:
					unknownCount.Add(1)
				}
			}
		}
	}()
}

func nullTerm(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// handleCubinLoaded retains identity and section locations independently of
// instruction bytes. Original-file provenance is optional; a file-backed upload
// holds the file open instead of the image. Memory-only images use the bounded
// code cache, which rereads them on a sample miss; queued uploads can also
// retain the raw image.
func handleCubinLoaded(ev gpu.CuptiCubinEvent, path string, exeRep reporter.ExecutableReporter) {
	data, err := gpu.ReadCubinFromProcess(ev.Pid, ev.CubinPtr, ev.CubinSize)
	if err != nil {
		log.Warnf("[cuda] failed to read cubin from pid %d: %v", ev.Pid, err)
		return
	}

	fileID, err := libpf.FileIDFromExecutableReader(bytes.NewReader(data))
	if err != nil {
		log.Warnf("[cuda] failed to compute cubin file ID: %v", err)
		return
	}

	smVersion, texts, err := gpu.ParseCubinELFMetadata(bytes.NewReader(data))
	if err != nil {
		log.Warnf("[cuda] failed to parse cubin ELF (crc=0x%x): %v", ev.CubinCRC, err)
		return
	}

	var source *gpu.CubinFileSource
	if path != "" {
		source, err = gpu.MatchCubinFile(ev.Pid, path, data)
		if err != nil {
			log.Debugf("[cuda] original cubin unavailable (crc=0x%x): %v", ev.CubinCRC, err)
		}
	}
	info := &gpu.CubinInfo{
		CRC:       ev.CubinCRC,
		FileID:    fileID,
		SMVersion: smVersion,
		Texts:     texts,
		Source:    source,
	}
	gpu.CacheCubinCode(info, ev.Pid, ev.CubinPtr, data)
	gpu.StoreCubin(info)

	log.Debugf("[cuda] cubin loaded: crc=0x%x sm=%d texts=%d fileID=%s",
		ev.CubinCRC, smVersion, len(texts), fileID)

	if exeRep == nil {
		return
	}
	var uploadProcess process.Process
	if source != nil {
		uploadProcess = source.UploadProcess()
	} else {
		uploadProcess = gpu.NewCubinProcess(ev.Pid, data)
	}
	cubinName := fmt.Sprintf("cubin-%016x", ev.CubinCRC)
	// GnuBuildID left empty -- cubins don't have .note.gnu.build-id. The
	// uploader falls back to BUILD_ID_TYPE_HASH with the FileID, which
	// matches what buildStacktraceRecord sends for the frame.
	mappingFile := libpf.NewFrameMappingFile(libpf.FrameMappingFileData{
		FileID:   fileID,
		FileName: libpf.Intern(cubinName),
	})
	exeRep.ReportExecutable(&reporter.ExecutableMetadata{
		MappingFile: mappingFile,
		Process:     uploadProcess,
		Mapping:     &process.RawMapping{Path: cubinName},
	})
}
