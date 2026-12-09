package core

import (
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

const genericDeniedErr = "access denied"

type fileRPCReq struct {
	Op     string `json:"op"` // "list", "stat", "read"
	Path   string `json:"path"`
	Cursor int    `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	Length int64  `json:"length,omitempty"`
}

type fileRPCResp struct {
	OK      bool        `json:"ok"`
	Error   string      `json:"error,omitempty"`
	Entries []FileEntry `json:"entries,omitempty"`
	Next    int         `json:"next,omitempty"`
	Entry   *FileEntry  `json:"entry,omitempty"`
	DataB64 []byte      `json:"data,omitempty"`
	EOF     bool        `json:"eof,omitempty"`
}

// FileServer enforces manifest permissions and serves Storage over StreamFiles (0x02).
type FileServer struct {
	mu       sync.RWMutex
	selfID   string
	manifest *Manifest
	storage  Storage
	audit    *AuditLogger
}

// NewFileServer creates a FileServer enforcing m on storage and logging to audit.
func NewFileServer(selfID string, m *Manifest, st Storage, audit *AuditLogger) *FileServer {
	return &FileServer{
		selfID:   selfID,
		manifest: m,
		storage:  st,
		audit:    audit,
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
	}
}

func opToCap(op string) string {
	switch op {
	case "list", "stat":
		return CapFilesList
	case "read":
		return CapFilesRead
	default:
		return ""
	}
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
