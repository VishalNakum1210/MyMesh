package core

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const MaxListEntries = 5000

var (
	ErrPathDenied = errors.New("path denied")
	ErrNotRegular = errors.New("not a regular file or directory")
	ErrExists     = errors.New("destination already exists")
	ErrNoSpace    = errors.New("insufficient disk space")
)

// WriteHandle represents an open .part file ready for chunked/resumable writes.
type WriteHandle struct {
	File      *os.File
	StatePath string
	Commit    func() error
	CloseOnly func() error
}

// FileEntry describes a file or directory returned by Storage.List / Stat.
type FileEntry struct {
	Name    string `json:"name"`
	IsDir   bool   `json:"is_dir"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
}

// Storage abstracts root-jailed file access across Linux and Windows (Sec. 6.5).
type Storage interface {
	Roots() []string
	List(vpath string, cursor, limit int) ([]FileEntry, int, error)
	Stat(vpath string) (FileEntry, error)
	OpenRead(vpath string) (*os.File, int64, error)
	PrepareWrite(vpath string, size uint64, overwrite bool) (*WriteHandle, error)
	FreeSpaceBytes(alias string) (uint64, error)
}

// SplitVirtualPath parses a relative virtual path "<alias>[/seg1/seg2...]" and rejects
// absolute paths, NUL bytes, backslashes, '.', '..', empty segments, and >255-byte names.
func SplitVirtualPath(vpath string) (string, []string, error) {
	if vpath == "" {
		return "", nil, nil
	}
	if strings.ContainsRune(vpath, '\x00') {
		return "", nil, fmt.Errorf("%w: NUL byte", ErrPathDenied)
	}
	if strings.HasPrefix(vpath, "/") || strings.HasPrefix(vpath, `\`) || strings.ContainsRune(vpath, '\\') || strings.ContainsRune(vpath, ':') {
		return "", nil, fmt.Errorf("%w: invalid path prefix or separator", ErrPathDenied)
	}
	rawParts := strings.Split(vpath, "/")
	for _, seg := range rawParts {
		if seg == "" || seg == "." || seg == ".." || len(seg) > 255 {
			return "", nil, fmt.Errorf("%w: invalid segment %q", ErrPathDenied, seg)
		}
		if seg == ".mymesh" || seg == ".ssh" || seg == ".gnupg" {
			return "", nil, fmt.Errorf("%w: protected directory %q", ErrPathDenied, seg)
		}
	}
	return rawParts[0], rawParts[1:], nil
}

func isHiddenPartFile(name string) bool {
	return strings.HasSuffix(name, ".part") || strings.HasSuffix(name, ".part.state") ||
		name == ".mymesh" || name == ".ssh" || name == ".gnupg"
}

func sortedRootAliases(roots map[string]string) []string {
	out := make([]string, 0, len(roots))
	for k := range roots {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func paginateEntries(entries []FileEntry, cursor, limit int) ([]FileEntry, int) {
	if limit <= 0 || limit > MaxListEntries {
		limit = MaxListEntries
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor >= len(entries) {
		return nil, len(entries)
	}
	end := cursor + limit
	if end > len(entries) {
		end = len(entries)
	}
	next := end
	if end == len(entries) {
		next = -1
	}
	return entries[cursor:end], next
}

// LocalStorage implements Storage for the current OS using platform-specific
// open/traversal guards in storage_linux.go and storage_windows.go.
type LocalStorage struct {
	roots map[string]string
}

// NewLocalStorage creates a Storage mapping logical root aliases to local directories.
func NewLocalStorage(roots map[string]string) (*LocalStorage, error) {
	cleaned := make(map[string]string, len(roots))
	for alias, dir := range roots {
		if alias == "" || strings.ContainsAny(alias, `/\:`) || alias == "." || alias == ".." {
			return nil, fmt.Errorf("invalid root alias %q", alias)
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		info, err := os.Lstat(abs)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("root %q must be a real directory", alias)
		}
		cleaned[alias] = abs
	}
	return &LocalStorage{roots: cleaned}, nil
}

// Roots returns sorted configured root aliases.
func (s *LocalStorage) Roots() []string {
	return sortedRootAliases(s.roots)
}

// ReadAtRange reads up to length bytes from vpath starting at offset.
func ReadFileRange(st Storage, vpath string, offset, length int64) ([]byte, bool, error) {
	if offset < 0 || length < 0 || length > int64(MaxFileFrameBytes) {
		return nil, false, errors.New("invalid read range")
	}
	f, size, err := st.OpenRead(vpath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	if offset >= size {
		return []byte{}, true, nil
	}
	toRead := length
	if offset+toRead > size {
		toRead = size - offset
	}
	buf := make([]byte, toRead)
	n, err := io.ReadFull(io.NewSectionReader(f, offset, toRead), buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, false, err
	}
	eof := offset+int64(n) >= size
	return buf[:n], eof, nil
}
