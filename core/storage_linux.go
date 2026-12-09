//go:build linux

package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"
)

func (s *LocalStorage) openSafe(vpath string, wantDir bool) (*os.File, os.FileInfo, error) {
	alias, parts, err := SplitVirtualPath(vpath)
	if err != nil {
		return nil, nil, err
	}
	if len(parts) > 0 && isHiddenPartFile(parts[len(parts)-1]) {
		return nil, nil, fmt.Errorf("%w: hidden file", ErrPathDenied)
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

	realPath := filepath.Join(append([]string{rootDir}, parts...)...)
	f := os.NewFile(uintptr(curFD), realPath)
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
	dirFD := int(f.Fd())
	for _, de := range dirEntries {
		name := de.Name()
		if isHiddenPartFile(name) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		ft := st.Mode & unix.S_IFMT
		if ft != unix.S_IFREG && ft != unix.S_IFDIR {
			continue
		}
		out = append(out, FileEntry{
			Name:    name,
			IsDir:   ft == unix.S_IFDIR,
			Size:    st.Size,
			ModTime: st.Mtim.Sec,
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

// PrepareWrite opens a .part file safely inside a jailed Linux directory for chunked/resumable writes.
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

	curFD, err := unix.Open(rootDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, seg := range parts[:len(parts)-1] {
		nextFD, err := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPathDenied, err)
		}
		curFD = nextFD
	}

	var st unix.Stat_t
	if err := unix.Fstatat(curFD, fileName, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			_ = unix.Close(curFD)
			return nil, fmt.Errorf("%w: cannot overwrite directory", ErrPathDenied)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			_ = unix.Close(curFD)
			return nil, ErrNotRegular
		}
		if !overwrite {
			_ = unix.Close(curFD)
			return nil, ErrExists
		}
	} else if !errors.Is(err, unix.ENOENT) {
		_ = unix.Close(curFD)
		return nil, err
	}

	partName := fileName + ".part"
	partFD, err := unix.Openat(curFD, partName, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		_ = unix.Close(curFD)
		return nil, err
	}
	_ = unix.Close(curFD)

	parentDir := filepath.Join(append([]string{rootDir}, parts[:len(parts)-1]...)...)
	partPath := filepath.Join(parentDir, partName)
	finalPath := filepath.Join(parentDir, fileName)
	statePath := partPath + ".state"
	pf := os.NewFile(uintptr(partFD), partPath)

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
