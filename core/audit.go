package core

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	genesisAuditHash       = "0000000000000000000000000000000000000000000000000000000000000000"
	defaultMaxAuditFileLen = 4 << 20 // 4 MiB per rotated audit file
	maxAuditReadBytes      = 1 << 20 // 1 MiB cap per Sec. 6.11
)

// AuditEntry is one tamper-evident JSON line in the target's audit log (Sec. 6.11).
type AuditEntry struct {
	Time         string `json:"time"`
	ControllerID string `json:"controller_id"`
	Capability   string `json:"capability"`
	Target       string `json:"target"`
	Result       string `json:"result"`
	PrevHash     string `json:"prev_hash"`
	Hash         string `json:"hash"`
}

// AuditLogger appends hash-chained JSON lines and rotates by size.
type AuditLogger struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	lastHash string
}

// NewAuditLogger initializes an AuditLogger at path, continuing the hash chain if the file exists.
func NewAuditLogger(path string, maxBytes int64) (*AuditLogger, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxAuditFileLen
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lastHash, err := readLastAuditHash(path)
	if err != nil {
		return nil, err
	}
	return &AuditLogger{
		path:     path,
		maxBytes: maxBytes,
		lastHash: lastHash,
	}, nil
}

func readLastAuditHash(path string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return genesisAuditHash, nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()

	last := genesisAuditHash
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return "", fmt.Errorf("corrupt audit line: %w", err)
		}
		last = e.Hash
	}
	return last, sc.Err()
}

func computeAuditLineHash(e AuditEntry) (string, error) {
	e.Hash = ""
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Log appends one audit entry (never logging secrets or file contents) and rotates if needed.
func (l *AuditLogger) Log(controllerID, capability, target, result string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if info, err := os.Stat(l.path); err == nil && info.Size() >= l.maxBytes {
		rotName := fmt.Sprintf("%s.%d", l.path, time.Now().UTC().UnixNano())
		if err := os.Rename(l.path, rotName); err != nil {
			return err
		}
	}

	e := AuditEntry{
		Time:         time.Now().UTC().Format(time.RFC3339Nano),
		ControllerID: controllerID,
		Capability:   capability,
		Target:       target,
		Result:       result,
		PrevHash:     l.lastHash,
	}
	h, err := computeAuditLineHash(e)
	if err != nil {
		return err
	}
	e.Hash = h

	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	l.lastHash = h
	return nil
}

// ReadPaged returns up to limit entries starting at offset cursor, capped at 1 MiB (Sec. 6.11).
func (l *AuditLogger) ReadPaged(cursor, limit int) ([]AuditEntry, int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	files, err := l.orderedFiles()
	if err != nil {
		return nil, 0, err
	}
	var all []AuditEntry
	for _, fp := range files {
		entries, err := parseAuditFile(fp)
		if err != nil {
			return nil, 0, err
		}
		all = append(all, entries...)
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor >= len(all) {
		return nil, len(all), nil
	}
	var out []AuditEntry
	var totalBytes int
	next := cursor
	for i := cursor; i < len(all) && len(out) < limit; i++ {
		b, _ := json.Marshal(all[i])
		if totalBytes+len(b)+1 > maxAuditReadBytes {
			break
		}
		totalBytes += len(b) + 1
		out = append(out, all[i])
		next = i + 1
	}
	return out, next, nil
}

func (l *AuditLogger) orderedFiles() ([]string, error) {
	matches, err := filepath.Glob(l.path + ".*")
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	if _, err := os.Stat(l.path); err == nil {
		matches = append(matches, l.path)
	}
	return matches, nil
}

func parseAuditFile(fp string) ([]AuditEntry, error) {
	f, err := os.Open(fp)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []AuditEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// VerifyAuditChain checks hash-chain integrity across rotated files and the active log.
func VerifyAuditChain(basePath string) error {
	l := &AuditLogger{path: basePath}
	files, err := l.orderedFiles()
	if err != nil {
		return err
	}
	expectedPrev := genesisAuditHash
	for _, fp := range files {
		entries, err := parseAuditFile(fp)
		if err != nil {
			return err
		}
		for i, e := range entries {
			if e.PrevHash != expectedPrev {
				return fmt.Errorf("audit chain break at %s line %d", filepath.Base(fp), i+1)
			}
			wantHash, err := computeAuditLineHash(e)
			if err != nil || wantHash != e.Hash {
				return fmt.Errorf("audit hash mismatch at %s line %d", filepath.Base(fp), i+1)
			}
			expectedPrev = e.Hash
		}
	}
	return nil
}
