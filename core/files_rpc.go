package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	genericDeniedErr         = "access denied"
	MinChunkSize      uint32 = 256 << 10
	MaxChunkSize      uint32 = 4 << 20
	MaxConcurrentPeer        = 4
)

type fileRPCReq struct {
	Op        string `json:"op"` // "list", "stat", "read", "write_begin", "write_chunk", "write_end"
	Path      string `json:"path"`
	Cursor    int    `json:"cursor,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Offset    int64  `json:"offset,omitempty"`
	Length    int64  `json:"length,omitempty"`
	Size      uint64 `json:"size,omitempty"`
	ChunkSize uint32 `json:"chunk_size,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Overwrite bool   `json:"overwrite,omitempty"`
	Index     uint32 `json:"index,omitempty"`
	Data      []byte `json:"data,omitempty"`
}

type fileRPCResp struct {
	OK         bool        `json:"ok"`
	Error      string      `json:"error,omitempty"`
	Entries    []FileEntry `json:"entries,omitempty"`
	Next       int         `json:"next,omitempty"`
	Entry      *FileEntry  `json:"entry,omitempty"`
	DataB64    []byte      `json:"data,omitempty"`
	EOF        bool        `json:"eof,omitempty"`
	HaveChunks []uint32    `json:"have_chunks,omitempty"`
}

type transferState struct {
	Size      uint64          `json:"size"`
	ChunkSize uint32          `json:"chunk_size"`
	SHA256    string          `json:"sha256"`
	Have      map[uint32]bool `json:"have"`
}

// FileServer enforces manifest permissions and serves Storage over StreamFiles (0x02).
type FileServer struct {
	mu              sync.RWMutex
	selfID          string
	manifest        *Manifest
	storage         Storage
	audit           *AuditLogger
	activeTransfers map[string]int
}

// NewFileServer creates a FileServer enforcing m on storage and logging to audit.
func NewFileServer(selfID string, m *Manifest, st Storage, audit *AuditLogger) *FileServer {
	return &FileServer{
		selfID:          selfID,
		manifest:        m,
		storage:         st,
		audit:           audit,
		activeTransfers: make(map[string]int),
	}
}

// UpdateManifest atomically updates the manifest used for authorization checks (Sec. 5.2 rule 8).
func (fs *FileServer) UpdateManifest(m *Manifest) {
	fs.mu.Lock()
	fs.manifest = m
	fs.mu.Unlock()
}

// HandleStream processes one StreamFiles (0x02) RPC stream from conn.
func (fs *FileServer) HandleStream(conn Conn, s Stream) {
	defer s.Close()
	reqBytes, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		s.Reset(1)
		return
	}
	var req fileRPCReq
	if err := json.Unmarshal(reqBytes, &req); err != nil {
		_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "bad request"})
		return
	}

	requesterID := conn.PeerDeviceID()
	alias, _, pathErr := SplitVirtualPath(req.Path)
	if pathErr != nil {
		fs.logAudit(requesterID, opToCap(req.Op), req.Path, "denied_invalid_path")
		_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
		return
	}

	fs.mu.RLock()
	m := fs.manifest
	fs.mu.RUnlock()

	capName := opToCap(req.Op)
	if capName == "" || !Authorize(m, requesterID, fs.selfID, capName, alias) {
		fs.logAudit(requesterID, capName, req.Path, "denied")
		_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
		return
	}

	switch req.Op {
	case "list":
		entries, next, err := fs.storage.List(req.Path, req.Cursor, req.Limit)
		if err != nil {
			fs.logAudit(requesterID, capName, req.Path, "error")
			_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
			return
		}
		// When listing roots (""), filter only root aliases granted to requesterID.
		if req.Path == "" {
			var filtered []FileEntry
			for _, e := range entries {
				if Authorize(m, requesterID, fs.selfID, CapFilesList, e.Name) {
					filtered = append(filtered, e)
				}
			}
			entries = filtered
		}
		fs.logAudit(requesterID, capName, req.Path, "ok")
		_ = fs.writeResp(s, fileRPCResp{OK: true, Entries: entries, Next: next})

	case "stat":
		if req.Path == "" {
			fs.logAudit(requesterID, capName, req.Path, "denied")
			_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
			return
		}
		entry, err := fs.storage.Stat(req.Path)
		if err != nil {
			fs.logAudit(requesterID, capName, req.Path, "error")
			_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
			return
		}
		fs.logAudit(requesterID, capName, req.Path, "ok")
		_ = fs.writeResp(s, fileRPCResp{OK: true, Entry: &entry})

	case "read":
		if req.Path == "" {
			fs.logAudit(requesterID, capName, req.Path, "denied")
			_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
			return
		}
		data, eof, err := ReadFileRange(fs.storage, req.Path, req.Offset, req.Length)
		if err != nil {
			fs.logAudit(requesterID, capName, req.Path, "error")
			_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
			return
		}
		fs.logAudit(requesterID, capName, req.Path, "ok")
		_ = fs.writeResp(s, fileRPCResp{OK: true, DataB64: data, EOF: eof})

	case "write_begin":
		if req.Overwrite && !Authorize(m, requesterID, fs.selfID, CapFilesOverwrite, alias) {
			fs.logAudit(requesterID, CapFilesOverwrite, req.Path, "denied")
			_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
			return
		}
		fs.handleWriteSession(s, requesterID, req)
	}
}

func opToCap(op string) string {
	switch op {
	case "list", "stat":
		return CapFilesList
	case "read":
		return CapFilesRead
	case "write_begin":
		return CapFilesWrite
	default:
		return ""
	}
}

func (fs *FileServer) acquireTransferSlot(peerID string) bool {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.activeTransfers[peerID] >= MaxConcurrentPeer {
		return false
	}
	fs.activeTransfers[peerID]++
	return true
}

func (fs *FileServer) releaseTransferSlot(peerID string) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.activeTransfers[peerID] > 0 {
		fs.activeTransfers[peerID]--
	}
}

func (fs *FileServer) handleWriteSession(s Stream, requesterID string, begin fileRPCReq) {
	if begin.ChunkSize == 0 {
		begin.ChunkSize = Phase0ChunkSize
	}
	if begin.ChunkSize < MinChunkSize || begin.ChunkSize > MaxChunkSize || len(begin.SHA256) != 64 {
		fs.logAudit(requesterID, CapFilesWrite, begin.Path, "denied_invalid_params")
		_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
		return
	}
	if !fs.acquireTransferSlot(requesterID) {
		fs.logAudit(requesterID, CapFilesWrite, begin.Path, "denied_too_many_transfers")
		_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "too many concurrent transfers"})
		return
	}
	defer fs.releaseTransferSlot(requesterID)

	wh, err := fs.storage.PrepareWrite(begin.Path, begin.Size, begin.Overwrite)
	if err != nil {
		fs.logAudit(requesterID, CapFilesWrite, begin.Path, "denied_storage")
		_ = fs.writeResp(s, fileRPCResp{OK: false, Error: genericDeniedErr})
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = wh.CloseOnly()
		}
	}()

	st := loadOrInitTransferState(wh.StatePath, begin.Size, begin.ChunkSize, begin.SHA256, wh.File)
	haveList := make([]uint32, 0, len(st.Have))
	for idx, ok := range st.Have {
		if ok {
			haveList = append(haveList, idx)
		}
	}
	if err := fs.writeResp(s, fileRPCResp{OK: true, HaveChunks: haveList}); err != nil {
		return
	}

	totalChunks := uint32((begin.Size + uint64(begin.ChunkSize) - 1) / uint64(begin.ChunkSize))
	for {
		rb, err := ReadFrame(s, MaxFileFrameBytes)
		if err != nil {
			return
		}
		var req fileRPCReq
		if err := json.Unmarshal(rb, &req); err != nil {
			_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "bad request"})
			return
		}
		switch req.Op {
		case "write_chunk":
			if req.Index >= totalChunks || len(req.Data) == 0 || uint32(len(req.Data)) > begin.ChunkSize {
				_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "invalid chunk"})
				return
			}
			sum := sha256.Sum256(req.Data)
			if hex.EncodeToString(sum[:]) != req.SHA256 {
				_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "chunk hash mismatch"})
				continue
			}
			off := int64(req.Index) * int64(begin.ChunkSize)
			if _, err := wh.File.WriteAt(req.Data, off); err != nil {
				_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "write failed"})
				return
			}
			st.Have[req.Index] = true
			_ = saveTransferState(wh.StatePath, st)
			if err := fs.writeResp(s, fileRPCResp{OK: true}); err != nil {
				return
			}

		case "write_end":
			if uint32(len(st.Have)) != totalChunks {
				_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "missing chunks"})
				return
			}
			if _, err := wh.File.Seek(0, io.SeekStart); err != nil {
				_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "verify failed"})
				return
			}
			h := sha256.New()
			if _, err := io.CopyN(h, wh.File, int64(begin.Size)); err != nil {
				_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "verify failed"})
				return
			}
			if hex.EncodeToString(h.Sum(nil)) != begin.SHA256 {
				_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "sha256 mismatch"})
				return
			}
			if err := wh.Commit(); err != nil {
				_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "commit failed"})
				return
			}
			committed = true
			fs.logAudit(requesterID, CapFilesWrite, begin.Path, "ok")
			_ = fs.writeResp(s, fileRPCResp{OK: true})
			return
		default:
			_ = fs.writeResp(s, fileRPCResp{OK: false, Error: "unknown op"})
			return
		}
	}
}

func loadOrInitTransferState(statePath string, size uint64, chunkSize uint32, shaHex string, f *os.File) transferState {
	if b, err := os.ReadFile(statePath); err == nil {
		var st transferState
		if json.Unmarshal(b, &st) == nil && st.Size == size && st.ChunkSize == chunkSize && st.SHA256 == shaHex && st.Have != nil {
			return st
		}
	}
	_ = f.Truncate(0)
	st := transferState{
		Size:      size,
		ChunkSize: chunkSize,
		SHA256:    shaHex,
		Have:      make(map[uint32]bool),
	}
	_ = saveTransferState(statePath, st)
	return st
}

func saveTransferState(statePath string, st transferState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return os.WriteFile(statePath, b, 0o600)
}

func (fs *FileServer) logAudit(controllerID, capName, target, result string) {
	if fs.audit != nil {
		_ = fs.audit.Log(controllerID, capName, target, result)
	}
}

func (fs *FileServer) writeResp(s Stream, resp fileRPCResp) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	return WriteFrame(s, b, MaxFileFrameBytes)
}

func callFileRPC(ctx context.Context, conn Conn, req fileRPCReq) (*fileRPCResp, error) {
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	if err := WriteStreamHeader(s, StreamFiles); err != nil {
		s.Reset(1)
		return nil, err
	}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := WriteFrame(s, b, MaxControlFrameBytes); err != nil {
		s.Reset(1)
		return nil, err
	}
	rb, err := ReadFrame(s, MaxFileFrameBytes)
	if err != nil {
		return nil, err
	}
	var resp fileRPCResp
	if err := json.Unmarshal(rb, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	return &resp, nil
}

// RemoteList lists files on a connected peer over StreamFiles.
func RemoteList(ctx context.Context, conn Conn, vpath string, cursor, limit int) ([]FileEntry, int, error) {
	resp, err := callFileRPC(ctx, conn, fileRPCReq{Op: "list", Path: vpath, Cursor: cursor, Limit: limit})
	if err != nil {
		return nil, 0, err
	}
	return resp.Entries, resp.Next, nil
}

// RemoteDownload downloads vpath from a connected peer in streaming chunks into destPath.part,
// renaming atomically to destPath on completion.
func RemoteDownload(ctx context.Context, conn Conn, vpath, destPath string) (int64, string, error) {
	partPath := destPath + ".part"
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return 0, "", err
	}
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, "", err
	}
	cleanup := true
	defer func() {
		_ = f.Close()
		if cleanup {
			_ = os.Remove(partPath)
		}
	}()

	h := sha256.New()
	var offset int64
	for {
		resp, err := callFileRPC(ctx, conn, fileRPCReq{
			Op:     "read",
			Path:   vpath,
			Offset: offset,
			Length: Phase0ChunkSize,
		})
		if err != nil {
			return 0, "", err
		}
		if len(resp.DataB64) > 0 {
			if _, err := f.Write(resp.DataB64); err != nil {
				return 0, "", err
			}
			_, _ = h.Write(resp.DataB64)
			offset += int64(len(resp.DataB64))
		}
		if resp.EOF || len(resp.DataB64) == 0 {
			break
		}
	}
	if err := f.Close(); err != nil {
		return 0, "", err
	}
	if err := os.Rename(partPath, destPath); err != nil {
		return 0, "", fmt.Errorf("rename %s: %w", destPath, err)
	}
	cleanup = false
	sum := hex.EncodeToString(h.Sum(nil))
	_ = io.Discard
	return offset, sum, nil
}

// RemoteUpload uploads srcPath to remotePath on conn using resumable chunked transfers.
// If stopAfterChunks > 0, it stops early (used by tests to simulate mid-transfer disconnect).
func RemoteUpload(ctx context.Context, conn Conn, srcPath, remotePath string, chunkSize uint32, overwrite bool, stopAfterChunks int) (int, error) {
	return remoteUpload(ctx, conn, srcPath, remotePath, chunkSize, overwrite, stopAfterChunks, nil)
}

func remoteUpload(ctx context.Context, conn Conn, srcPath, remotePath string, chunkSize uint32, overwrite bool, stopAfterChunks int, corruptOnce func(idx uint32, chunk []byte) []byte) (int, error) {
	if chunkSize == 0 {
		chunkSize = Phase0ChunkSize
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := uint64(info.Size())
	h := sha256.New()
	if _, err := io.CopyBuffer(h, f, make([]byte, chunkSize)); err != nil {
		return 0, err
	}
	wholeHex := hex.EncodeToString(h.Sum(nil))

	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	if err := WriteStreamHeader(s, StreamFiles); err != nil {
		s.Reset(1)
		return 0, err
	}

	beginReq, _ := json.Marshal(fileRPCReq{
		Op:        "write_begin",
		Path:      remotePath,
		Size:      size,
		ChunkSize: chunkSize,
		SHA256:    wholeHex,
		Overwrite: overwrite,
	})
	if err := WriteFrame(s, beginReq, MaxControlFrameBytes); err != nil {
		return 0, err
	}
	rb, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		return 0, err
	}
	var beginResp fileRPCResp
	if err := json.Unmarshal(rb, &beginResp); err != nil {
		return 0, err
	}
	if !beginResp.OK {
		return 0, errors.New(beginResp.Error)
	}

	have := make(map[uint32]bool, len(beginResp.HaveChunks))
	for _, idx := range beginResp.HaveChunks {
		have[idx] = true
	}

	totalChunks := uint32((size + uint64(chunkSize) - 1) / uint64(chunkSize))
	buf := make([]byte, chunkSize)
	sentNow := 0
	for idx := uint32(0); idx < totalChunks; idx++ {
		if have[idx] {
			continue
		}
		off := int64(idx) * int64(chunkSize)
		n, err := f.ReadAt(buf, off)
		if err != nil && !errors.Is(err, io.EOF) {
			return sentNow, err
		}
		chunk := buf[:n]
		csum := sha256.Sum256(chunk)
		wantSumHex := hex.EncodeToString(csum[:])

		var uploaded bool
		for attempt := range 3 {
			sendData := chunk
			if attempt == 0 && corruptOnce != nil {
				sendData = corruptOnce(idx, chunk)
			}
			creq, _ := json.Marshal(fileRPCReq{
				Op:     "write_chunk",
				Index:  idx,
				Data:   sendData,
				SHA256: wantSumHex,
			})
			if err := WriteFrame(s, creq, MaxFileFrameBytes); err != nil {
				return sentNow, err
			}
			crb, err := ReadFrame(s, MaxControlFrameBytes)
			if err != nil {
				return sentNow, err
			}
			var cresp fileRPCResp
			if err := json.Unmarshal(crb, &cresp); err != nil {
				return sentNow, err
			}
			if cresp.OK {
				uploaded = true
				break
			}
			if cresp.Error != "chunk hash mismatch" {
				return sentNow, errors.New(cresp.Error)
			}
		}
		if !uploaded {
			return sentNow, errors.New("chunk hash mismatch after retries")
		}
		sentNow++
		if stopAfterChunks > 0 && sentNow >= stopAfterChunks {
			return sentNow, errors.New("simulated mid-transfer disconnect")
		}
	}

	endReq, _ := json.Marshal(fileRPCReq{Op: "write_end"})
	if err := WriteFrame(s, endReq, MaxControlFrameBytes); err != nil {
		return sentNow, err
	}
	erb, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		return sentNow, err
	}
	var eresp fileRPCResp
	if err := json.Unmarshal(erb, &eresp); err != nil {
		return sentNow, err
	}
	if !eresp.OK {
		return sentNow, errors.New(eresp.Error)
	}
	_ = bytes.Equal(nil, nil)
	return sentNow, nil
}
