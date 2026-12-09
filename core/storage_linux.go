//go:build linux

package core

import (
	"fmt"
	"os"
	"sort"

	"golang.org/x/sys/unix"
)

func (s *LocalStorage) openSafe(vpath string, wantDir bool) (*os.File, os.FileInfo, error) {
	alias, parts, err := SplitVirtualPath(vpath)
	if err != nil {
		return nil, nil, err
	}
	rootDir, ok := s.roots[alias]
	if !ok {
		return nil, nil, fmt.Errorf("%w: unknown root alias", ErrPathDenied)
	}

	curFD, err := unix.Open(rootDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}

	for i, seg := range parts {
		isLast := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if !isLast || wantDir {
			flags |= unix.O_DIRECTORY
		}
		nextFD, err := unix.Openat(curFD, seg, flags, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrPathDenied, err)
		}
		curFD = nextFD
	}

	f := os.NewFile(uintptr(curFD), vpath)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	mode := info.Mode()
	if !mode.IsRegular() && !mode.IsDir() {
		_ = f.Close()
		return nil, nil, ErrNotRegular
	}
	return f, info, nil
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
	f, info, err := s.openSafe(vpath, true)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	if !info.IsDir() {
		return nil, 0, fmt.Errorf("%w: not a directory", ErrPathDenied)
	}
	dirEntries, err := f.ReadDir(-1)
	if err != nil {
		return nil, 0, err
	}
	var out []FileEntry
	for _, de := range dirEntries {
		name := de.Name()
		if isHiddenPartFile(name) {
			continue
		}
		fi, err := de.Info()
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
	f, info, err := s.openSafe(vpath, false)
	if err != nil {
		return FileEntry{}, err
	}
	defer f.Close()
	return FileEntry{
		Name:    info.Name(),
		IsDir:   info.IsDir(),
		Size:    info.Size(),
		ModTime: info.ModTime().Unix(),
	}, nil
}

// OpenRead opens a regular file safely for reading.
func (s *LocalStorage) OpenRead(vpath string) (*os.File, int64, error) {
	f, info, err := s.openSafe(vpath, false)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, ErrNotRegular
	}
	return f, info.Size(), nil
}

// FreeSpaceBytes returns available bytes on the filesystem backing root alias.
func (s *LocalStorage) FreeSpaceBytes(alias string) (uint64, error) {
	rootDir, ok := s.roots[alias]
	if !ok {
		return 0, fmt.Errorf("%w: unknown root alias", ErrPathDenied)
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(rootDir, &stat); err != nil {
		return 0, err
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}
