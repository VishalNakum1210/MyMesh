//go:build windows

package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"golang.org/x/sys/windows"
)

func checkNoReparsePoint(path string) error {
	p16, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attrs, err := syscall.GetFileAttributes(p16)
	if err != nil {
		return err
	}
	if attrs&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("%w: symlink or junction blocked", ErrPathDenied)
	}
	return nil
}

func (s *LocalStorage) resolveSafe(vpath string) (string, os.FileInfo, error) {
	alias, parts, err := SplitVirtualPath(vpath)
	if err != nil {
		return "", nil, err
	}
	rootDir, ok := s.roots[alias]
	if !ok {
		return "", nil, fmt.Errorf("%w: unknown root alias", ErrPathDenied)
	}
	if err := checkNoReparsePoint(rootDir); err != nil {
		return "", nil, err
	}
	cur := rootDir
	for _, seg := range parts {
		cur = filepath.Join(cur, seg)
		if err := checkNoReparsePoint(cur); err != nil {
			return "", nil, err
		}
	}
	info, err := os.Lstat(cur)
	if err != nil {
		return "", nil, err
	}
	mode := info.Mode()
	if !mode.IsRegular() && !mode.IsDir() {
		return "", nil, ErrNotRegular
	}
	return cur, info, nil
}

// List returns paged directory entries (excluding .part files) or root aliases when vpath == "".
func (s *LocalStorage) List(vpath string, cursor, limit int) ([]FileEntry, int, error) {
	if vpath == "" {
		aliases := s.Roots()
		entries := make([]FileEntry, 0, len(aliases))
		for _, a := range aliases {
			entries = append(entries, FileEntry{Name: a, IsDir: true})
		}
		page, next := paginateEntries(entries, cursor, limit)
		return page, next, nil
	}
	dirPath, info, err := s.resolveSafe(vpath)
	if err != nil {
		return nil, 0, err
	}
	if !info.IsDir() {
		return nil, 0, fmt.Errorf("%w: not a directory", ErrPathDenied)
	}
	dirEntries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, 0, err
	}
	var out []FileEntry
	for _, de := range dirEntries {
		name := de.Name()
		if isHiddenPartFile(name) {
			continue
		}
		full := filepath.Join(dirPath, name)
		if err := checkNoReparsePoint(full); err != nil {
			continue
		}
		fi, err := os.Lstat(full)
		if err != nil {
			continue
		}
		if !fi.Mode().IsRegular() && !fi.Mode().IsDir() {
			continue
		}
		out = append(out, FileEntry{
			Name:    name,
			IsDir:   fi.IsDir(),
			Size:    fi.Size(),
			ModTime: fi.ModTime().Unix(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	page, next := paginateEntries(out, cursor, limit)
	return page, next, nil
}

// Stat returns metadata for a file or directory under a mapped root alias.
func (s *LocalStorage) Stat(vpath string) (FileEntry, error) {
	full, info, err := s.resolveSafe(vpath)
	if err != nil {
		return FileEntry{}, err
	}
	if isHiddenPartFile(filepath.Base(full)) {
		return FileEntry{}, ErrPathDenied
	}
	return FileEntry{
		Name:    info.Name(),
		IsDir:   info.IsDir(),
		Size:    info.Size(),
		ModTime: info.ModTime().Unix(),
	}, nil
}

// OpenRead opens a regular file safely for reading.
func (s *LocalStorage) OpenRead(vpath string) (*os.File, int64, error) {
	full, info, err := s.resolveSafe(vpath)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, ErrNotRegular
	}
	if isHiddenPartFile(filepath.Base(full)) {
		return nil, 0, ErrPathDenied
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, 0, err
	}
	return f, info.Size(), nil
}

// FreeSpaceBytes returns available bytes on the volume backing root alias.
func (s *LocalStorage) FreeSpaceBytes(alias string) (uint64, error) {
	rootDir, ok := s.roots[alias]
	if !ok {
		return 0, fmt.Errorf("%w: unknown root alias", ErrPathDenied)
	}
	p16, err := windows.UTF16PtrFromString(rootDir)
	if err != nil {
		return 0, err
	}
	var freeBytesAvail uint64
	if err := windows.GetDiskFreeSpaceEx(p16, &freeBytesAvail, nil, nil); err != nil {
		return 0, err
	}
	return freeBytesAvail, nil
}

// PrepareWrite opens a .part file safely inside a jailed Windows directory for chunked/resumable writes.
func (s *LocalStorage) PrepareWrite(vpath string, size uint64, overwrite bool) (*WriteHandle, error) {
	alias, parts, err := SplitVirtualPath(vpath)
	if err != nil || len(parts) == 0 {
		return nil, fmt.Errorf("%w: invalid write path", ErrPathDenied)
	}
	fileName := parts[len(parts)-1]
	if isHiddenPartFile(fileName) {
		return nil, fmt.Errorf("%w: reserved extension", ErrPathDenied)
	}
	rootDir, ok := s.roots[alias]
	if !ok {
		return nil, fmt.Errorf("%w: unknown root alias", ErrPathDenied)
	}
	free, err := s.FreeSpaceBytes(alias)
	if err != nil {
		return nil, err
	}
	if free < size {
		return nil, ErrNoSpace
	}

	if err := checkNoReparsePoint(rootDir); err != nil {
		return nil, err
	}
	cur := rootDir
	for _, seg := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, seg)
		if err := checkNoReparsePoint(cur); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPathDenied, err)
		}
		di, err := os.Lstat(cur)
		if err != nil || !di.IsDir() {
			return nil, fmt.Errorf("%w: invalid parent directory", ErrPathDenied)
		}
	}

	finalPath := filepath.Join(cur, fileName)
	if fi, err := os.Lstat(finalPath); err == nil {
		if err := checkNoReparsePoint(finalPath); err != nil {
			return nil, err
		}
		if fi.IsDir() {
			return nil, fmt.Errorf("%w: cannot overwrite directory", ErrPathDenied)
		}
		if !fi.Mode().IsRegular() {
			return nil, ErrNotRegular
		}
		if !overwrite {
			return nil, ErrExists
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	partPath := finalPath + ".part"
	if _, err := os.Lstat(partPath); err == nil {
		if err := checkNoReparsePoint(partPath); err != nil {
			return nil, err
		}
	}
	pf, err := os.OpenFile(partPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	statePath := partPath + ".state"

	return &WriteHandle{
		File:      pf,
		StatePath: statePath,
		CloseOnly: func() error { return pf.Close() },
		Commit: func() error {
			if err := pf.Close(); err != nil {
				return err
			}
			if err := os.Rename(partPath, finalPath); err != nil {
				return err
			}
			_ = os.Remove(statePath)
			return nil
		},
	}, nil
}
