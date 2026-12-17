package hostagent

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

const summaryDiagnosticCapacity = 16
const summaryDiagnosticMaxBytes = 8 << 10

// Summary and slow state-lock diagnostics are best-effort operational logs,
// never security evidence or action receipts. One process-lifetime worker uses
// the standard logger. A
// blocked writer can retain at most one bounded record plus this bounded queue;
// no request, read-model worker, Stop or Wait waits for diagnostic I/O/flush.
// The process queue is never closed. Private test queues are closed only after
// every producer has stopped and the controlled writer has been released.
type summaryDiagnosticOutput struct {
	once      sync.Once
	queue     chan string
	done      chan struct{}
	write     func(string)
	dropped   atomic.Uint64
	truncated atomic.Uint64
}

func newSummaryDiagnosticOutput(write func(string)) *summaryDiagnosticOutput {
	return &summaryDiagnosticOutput{queue: make(chan string, summaryDiagnosticCapacity), done: make(chan struct{}), write: write}
}

var processSummaryDiagnostics = newSummaryDiagnosticOutput(func(line string) { log.Print(line) })

func (o *summaryDiagnosticOutput) submit(line string) {
	if len(line) > summaryDiagnosticMaxBytes {
		suffix := " [diagnostic truncated]"
		end := summaryDiagnosticMaxBytes - len(suffix)
		for end > 0 && !utf8.RuneStart(line[end]) {
			end--
		}
		// Copy the prefix: the bounded queue must not retain an oversized backing
		// string, including when the writer is permanently blocked.
		line = strings.Clone(line[:end]) + suffix
		o.truncated.Add(1)
	}
	o.once.Do(func() {
		go func() {
			defer close(o.done)
			for line := range o.queue {
				o.write(line)
			}
		}()
	})
	select {
	case o.queue <- line:
	default:
		o.dropped.Add(1)
	}
}

func (g *summaryReadGate) diagnosticOutput() *summaryDiagnosticOutput {
	if g != nil && g.logOutput != nil {
		return g.logOutput
	}
	return processSummaryDiagnostics
}

func (g *summaryReadGate) logDiagnostic(format string, args ...any) {
	g.diagnosticOutput().submit(fmt.Sprintf(format, args...))
}
