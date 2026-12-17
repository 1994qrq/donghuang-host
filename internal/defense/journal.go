package defense

import (
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

var errJournalFull = errors.New("audit queue full")
var errJournalClosed = errors.New("audit journal closed")

const persistenceStallTimeout = 5 * time.Second

type journalEntry struct {
	data []byte
	ack  chan error
}

// One owner per file. No disk operations run under the engine state lock.
// Ordinary entries may be dropped on saturation; durable entries require Sync + acknowledgement.
type journal struct {
	mu       sync.Mutex
	closed   bool
	failure  string // first observed failure; lost or partial records require operator recovery
	lastSync time.Time
	queue    chan journalEntry
	done     chan struct{}
	path     string
	file     *os.File
	bytes    int64
	limit    int64
	onError  func()
	// Injectable persistence functions allow deterministic slow-disk/failure tests.
	write    func([]byte) (int, error)
	syncFile func() error
}

func newJournal(path string, onError func(), configure ...func(*journal)) (*journal, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	j := &journal{path: path, file: f, bytes: st.Size(), limit: 10 << 20, queue: make(chan journalEntry, 256), done: make(chan struct{}), onError: onError}
	j.write = func(b []byte) (int, error) { return j.file.Write(b) }
	j.syncFile = func() error { return j.file.Sync() }
	// Configure test I/O before the owner starts; hooks must not change afterwards.
	for _, setup := range configure {
		setup(j)
	}
	if err := j.sync(); err != nil {
		f.Close()
		return nil, err
	}
	go j.run()
	return j, nil
}
func (j *journal) append(data []byte, durable bool) error {
	if j == nil {
		return nil
	}
	entry := journalEntry{data: data}
	if durable {
		entry.ack = make(chan error, 1)
	}
	j.mu.Lock()
	if j.closed {
		j.mu.Unlock()
		return errJournalClosed
	}
	select {
	case j.queue <- entry:
	default:
		if j.failure == "" {
			j.failure = "queue_full"
		}
		j.mu.Unlock()
		return errJournalFull
	}
	j.mu.Unlock()
	if durable {
		return <-entry.ack
	}
	return nil
}
func (j *journal) close() {
	if j == nil {
		return
	}
	j.mu.Lock()
	if !j.closed {
		j.closed = true
		close(j.queue)
	}
	j.mu.Unlock()
	<-j.done
}

// status performs no disk I/O and never exposes filesystem paths or error text.
func (j *journal) status() map[string]any {
	if j == nil {
		return map[string]any{"ready": false, "state": "disabled", "reason": "not_configured"}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	state := "ready"
	reason := j.failure
	if time.Since(j.lastSync) > persistenceStallTimeout {
		state, reason = "stalled", "sync_overdue"
	}
	if j.failure != "" {
		state, reason = "failed", j.failure
	}
	if j.closed {
		state = "closed"
	}
	return map[string]any{"ready": state == "ready", "state": state, "reason": reason}
}

func (j *journal) sync() error {
	err := j.syncFile()
	if err == nil {
		j.mu.Lock()
		j.lastSync = time.Now()
		j.mu.Unlock()
	}
	return err
}

func (j *journal) failed(reason string) {
	j.mu.Lock()
	if j.failure == "" {
		j.failure = reason
	}
	j.mu.Unlock()
	if j.onError != nil {
		j.onError()
	}
}

func (j *journal) run() {
	defer close(j.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case entry, ok := <-j.queue:
			if !ok {
				if j.file != nil {
					if err := j.sync(); err != nil {
						j.failed("sync_failed")
					}
					if err := j.file.Close(); err != nil {
						j.failed("close_failed")
					}
				}
				return
			}
			err := j.persist(entry)
			if entry.ack != nil {
				entry.ack <- err
			}
		case <-ticker.C:
			// Ordinary asynchronous events also need Sync, even when no token is issued.
			if j.file != nil {
				if err := j.sync(); err != nil {
					j.failed("sync_failed")
				}
			}
		}
	}
}
func (j *journal) persist(entry journalEntry) error {
	if j.file == nil {
		j.failed("closed")
		return errJournalClosed
	}
	if j.bytes+int64(len(entry.data)) > j.limit && j.bytes > 0 {
		if err := j.sync(); err != nil {
			j.failed("sync_failed")
			return err
		}
		if err := j.file.Close(); err != nil {
			j.file = nil
			j.failed("close_failed")
			return err
		}
		j.file = nil
		err := os.Rename(j.path, j.path+".previous")
		f, openErr := os.OpenFile(j.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if openErr != nil {
			j.failed("rotation_failed")
			return openErr
		}
		j.file = f
		if err != nil {
			j.failed("rotation_failed")
			return err
		}
		j.bytes = 0
	}
	n, err := j.write(entry.data)
	j.bytes += int64(n)
	if err == nil && n != len(entry.data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		j.failed("write_failed")
	} else if entry.ack != nil {
		err = j.sync()
		if err != nil {
			j.failed("sync_failed")
		}
	}
	return err
}
func (e *Engine) auditError() { e.mu.Lock(); e.metrics.AuditErrors++; e.mu.Unlock() }
func (e *Engine) auditEnqueueError(err error) {
	if err == nil {
		return
	}
	e.mu.Lock()
	e.metrics.AuditErrors++
	if errors.Is(err, errJournalFull) {
		e.metrics.AuditDropped++
	}
	e.mu.Unlock()
}
