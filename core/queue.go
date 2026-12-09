package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	JobPending = "pending"
	JobRunning = "running"
	JobDone    = "done"
	JobFailed  = "failed"
)

// TransferJob represents one queued upload or download persisted across restarts.
type TransferJob struct {
	ID         string `json:"id"`
	Direction  string `json:"direction"` // "upload" or "download"
	PeerAddr   string `json:"peer_addr"`
	LocalPath  string `json:"local_path"`
	RemotePath string `json:"remote_path"`
	ChunkSize  uint32 `json:"chunk_size"`
	Overwrite  bool   `json:"overwrite"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
}

// TransferQueue persists jobs on disk and runs up to concurrency jobs in parallel
// with exponential-backoff reconnects.
type TransferQueue struct {
	mu          sync.Mutex
	path        string
	jobs        []TransferJob
	transport   Transport
	concurrency int
}

// NewTransferQueue loads or initializes a persistent TransferQueue at path.
func NewTransferQueue(path string, tr Transport, concurrency int) (*TransferQueue, error) {
	if concurrency <= 0 {
		concurrency = 2
	}
	if concurrency > MaxConcurrentPeer {
		concurrency = MaxConcurrentPeer
	}
	q := &TransferQueue{
		path:        path,
		transport:   tr,
		concurrency: concurrency,
	}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &q.jobs); err != nil {
			return nil, err
		}
		// Any job interrupted while "running" is reset to "pending" on restart for resume.
		for i := range q.jobs {
			if q.jobs[i].Status == JobRunning {
				q.jobs[i].Status = JobPending
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return q, nil
}

func (q *TransferQueue) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(q.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(q.jobs, "", "  ")
	if err != nil {
		return err
	}
	tmp := q.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, q.path)
}

// Enqueue adds a new TransferJob and persists the queue to disk.
func (q *TransferQueue) Enqueue(job TransferJob) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if job.ID == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		job.ID = hex.EncodeToString(b[:])
	}
	job.Status = JobPending
	job.Error = ""
	q.jobs = append(q.jobs, job)
	if err := q.saveLocked(); err != nil {
		return "", err
	}
	return job.ID, nil
}

// Jobs returns a snapshot of all jobs in the queue.
func (q *TransferQueue) Jobs() []TransferJob {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]TransferJob, len(q.jobs))
	copy(out, q.jobs)
	return out
}

// Run executes all pending jobs in parallel (up to concurrency) with reconnect backoff.
func (q *TransferQueue) Run(ctx context.Context) error {
	sem := make(chan struct{}, q.concurrency)
	var wg sync.WaitGroup

	q.mu.Lock()
	var indices []int
	for i := range q.jobs {
		if q.jobs[i].Status == JobPending {
			q.jobs[i].Status = JobRunning
			indices = append(indices, i)
		}
	}
	if err := q.saveLocked(); err != nil {
		q.mu.Unlock()
		return err
	}
	q.mu.Unlock()

	for _, idx := range indices {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			err := q.executeWithBackoff(ctx, q.jobs[i])
			q.mu.Lock()
			if err != nil {
				q.jobs[i].Status = JobFailed
				q.jobs[i].Error = err.Error()
			} else {
				q.jobs[i].Status = JobDone
				q.jobs[i].Error = ""
			}
			_ = q.saveLocked()
			q.mu.Unlock()
		}(idx)
	}
	wg.Wait()
	return nil
}

func (q *TransferQueue) executeWithBackoff(ctx context.Context, job TransferJob) error {
	backoff := 100 * time.Millisecond
	const maxBackoff = 2 * time.Second
	const maxAttempts = 5

	var lastErr error
	for attempt := range maxAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}

		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := q.transport.Dial(dialCtx, job.PeerAddr)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}

		switch job.Direction {
		case "upload":
			_, err = RemoteUpload(ctx, conn, job.LocalPath, job.RemotePath, job.ChunkSize, job.Overwrite, 0)
		case "download":
			_, _, err = RemoteDownload(ctx, conn, job.RemotePath, job.LocalPath)
		default:
			_ = conn.Close()
			return errors.New("unknown transfer direction")
		}
		_ = conn.Close()
		if err == nil {
			return nil
		}
		lastErr = err
	}
	return lastErr
}
