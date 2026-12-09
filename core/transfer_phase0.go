package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// Phase0ChunkSize is 1 MiB per streaming chunk (never buffers full file in memory).
	Phase0ChunkSize = 1 << 20
	maxFileNameLen  = 255
)

// TransferResult summarizes a completed streaming file transfer without exposing file contents.
type TransferResult struct {
	Name   string
	Size   uint64
	SHA256 string
}

// ValidateBaseFileName ensures a single-component safe filename (no paths, '..', NUL, or >255 bytes).
func ValidateBaseFileName(name string) error {
	if name == "" || len(name) > maxFileNameLen {
		return fmt.Errorf("invalid filename length: %d", len(name))
	}
	if name == "." || name == ".." {
		return errors.New("invalid filename")
	}
	if strings.ContainsRune(name, '\x00') {
		return errors.New("filename contains NUL byte")
	}
	if strings.ContainsAny(name, `/\`) {
		return errors.New("filename must not contain path separators")
	}
	return nil
}

// SendFileStream streams srcPath over a newly opened StreamFiles stream on conn.
// It streams in 1 MiB chunks without loading the whole file into memory.
func SendFileStream(ctx context.Context, conn Conn, srcPath string) (*TransferResult, error) {
	f, err := os.Open(srcPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("source is not a regular file")
	}
	baseName := filepath.Base(srcPath)
	if err := ValidateBaseFileName(baseName); err != nil {
		return nil, err
	}
	size := uint64(info.Size())

	// Precompute SHA-256 by streaming before sending header.
	h := sha256.New()
	if _, err := io.CopyBuffer(h, f, make([]byte, Phase0ChunkSize)); err != nil {
		return nil, fmt.Errorf("hash source file: %w", err)
	}
	sum := h.Sum(nil)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind source file: %w", err)
	}

	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	if err := WriteStreamHeader(s, StreamFiles); err != nil {
		s.Reset(1)
		return nil, err
	}

	// Header frame: [8B size BE][32B sha256][2B nameLen BE][name bytes]
	nameBytes := []byte(baseName)
	hdr := make([]byte, 8+32+2+len(nameBytes))
	binary.BigEndian.PutUint64(hdr[0:8], size)
	copy(hdr[8:40], sum)
	binary.BigEndian.PutUint16(hdr[40:42], uint16(len(nameBytes)))
	copy(hdr[42:], nameBytes)
	if err := WriteFrame(s, hdr, MaxControlFrameBytes); err != nil {
		s.Reset(1)
		return nil, err
	}

	buf := make([]byte, Phase0ChunkSize)
	var sent uint64
	for {
		n, readErr := f.Read(buf)
		if n > 0 {
			if err := WriteFrame(s, buf[:n], MaxFileFrameBytes); err != nil {
				s.Reset(1)
				return nil, err
			}
			sent += uint64(n)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			s.Reset(1)
			return nil, readErr
		}
	}
	if sent != size {
		s.Reset(1)
		return nil, fmt.Errorf("size mismatch while sending: sent %d != %d", sent, size)
	}
	// End-of-file empty frame.
	if err := WriteFrame(s, nil, MaxFileFrameBytes); err != nil {
		s.Reset(1)
		return nil, err
	}

	ack, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		return nil, fmt.Errorf("read receiver ack: %w", err)
	}
	if string(ack) != "OK" {
		return nil, fmt.Errorf("receiver rejected transfer: %q", string(ack))
	}

	return &TransferResult{
		Name:   baseName,
		Size:   size,
		SHA256: hex.EncodeToString(sum),
	}, nil
}

// ReceiveFileStream accepts one StreamFiles stream from conn, writes to a .part file in outDir,
// verifies size and SHA-256, and renames atomically to the final filename.
func ReceiveFileStream(ctx context.Context, conn Conn, outDir string) (*TransferResult, error) {
	s, err := conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	defer s.Close()

	stype, err := ReadStreamHeader(s)
	if err != nil || stype != StreamFiles {
		s.Reset(1)
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: expected files stream 0x02, got 0x%02x", ErrUnknownStreamType, stype)
	}

	hdr, err := ReadFrame(s, MaxControlFrameBytes)
	if err != nil {
		s.Reset(1)
		return nil, err
	}
	if len(hdr) < 42 {
		s.Reset(1)
		return nil, errors.New("malformed file header")
	}
	expectedSize := binary.BigEndian.Uint64(hdr[0:8])
	expectedSum := hdr[8:40]
	nameLen := int(binary.BigEndian.Uint16(hdr[40:42]))
	if len(hdr) != 42+nameLen {
		s.Reset(1)
		return nil, errors.New("malformed file header length")
	}
	baseName := string(hdr[42:])
	if err := ValidateBaseFileName(baseName); err != nil {
		s.Reset(1)
		return nil, err
	}

	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, err
	}
	partPath := filepath.Join(outDir, baseName+".part")
	finalPath := filepath.Join(outDir, baseName)

	pf, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		s.Reset(1)
		return nil, err
	}
	cleanup := true
	defer func() {
		_ = pf.Close()
		if cleanup {
			_ = os.Remove(partPath)
		}
	}()

	h := sha256.New()
	var received uint64
	for {
		chunk, err := ReadFrame(s, MaxFileFrameBytes)
		if err != nil {
			s.Reset(1)
			return nil, err
		}
		if len(chunk) == 0 {
			break
		}
		if received+uint64(len(chunk)) > expectedSize {
			s.Reset(1)
			return nil, errors.New("received more bytes than declared size")
		}
		if _, err := pf.Write(chunk); err != nil {
			s.Reset(1)
			return nil, err
		}
		_, _ = h.Write(chunk)
		received += uint64(len(chunk))
	}

	if received != expectedSize {
		_ = WriteFrame(s, []byte("SIZE_MISMATCH"), MaxControlFrameBytes)
		return nil, fmt.Errorf("size mismatch: got %d, expected %d", received, expectedSize)
	}
	actualSum := h.Sum(nil)
	if !bytes.Equal(actualSum, expectedSum) {
		_ = WriteFrame(s, []byte("HASH_MISMATCH"), MaxControlFrameBytes)
		return nil, errors.New("sha256 verification failed")
	}

	if err := pf.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(partPath, finalPath); err != nil {
		return nil, err
	}
	cleanup = false

	if err := WriteFrame(s, []byte("OK"), MaxControlFrameBytes); err != nil {
		return nil, err
	}
	_ = s.Close()
	// Wait for the sender to observe "OK" and close its half before the caller closes the QUIC connection.
	_ = s.SetDeadline(time.Now().Add(2 * time.Second))
	var drain [1]byte
	_, _ = s.Read(drain[:])

	return &TransferResult{
		Name:   baseName,
		Size:   received,
		SHA256: hex.EncodeToString(actualSum),
	}, nil
}
