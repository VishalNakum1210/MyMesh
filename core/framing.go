package core

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	ProtoVersion byte = 0x01

	StreamControl byte = 0x01
	StreamFiles   byte = 0x02
	StreamShell   byte = 0x03
	StreamActions byte = 0x04

	// MaxControlFrameBytes is the 1 MiB limit for control, list, action, and audit frames.
	MaxControlFrameBytes uint32 = 1 << 20
	// MaxFileFrameBytes is 4 MiB chunk data + 64 KiB protocol overhead.
	MaxFileFrameBytes uint32 = (4 << 20) + (64 << 10)
)

var (
	ErrUnknownStreamType = errors.New("unknown stream type")
	ErrUnsupportedProto  = errors.New("unsupported stream protocol version")
	ErrFrameTooLarge     = errors.New("frame exceeds maximum allowed size")
)

// WriteStreamHeader writes the 2-byte typed stream prefix (type + version 0x01).
func WriteStreamHeader(w io.Writer, streamType byte) error {
	_, err := w.Write([]byte{streamType, ProtoVersion})
	return err
}

// ReadStreamHeader reads and validates the 2-byte stream prefix.
func ReadStreamHeader(r io.Reader) (byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	switch hdr[0] {
	case StreamControl, StreamFiles, StreamShell, StreamActions:
	default:
		return 0, fmt.Errorf("%w: 0x%02x", ErrUnknownStreamType, hdr[0])
	}
	if hdr[1] != ProtoVersion {
		return 0, fmt.Errorf("%w: 0x%02x", ErrUnsupportedProto, hdr[1])
	}
	return hdr[0], nil
}

// WriteFrame writes a 4-byte big-endian length-prefixed payload bounded by maxBytes.
func WriteFrame(w io.Writer, payload []byte, maxBytes uint32) error {
	if uint64(len(payload)) > uint64(maxBytes) {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), maxBytes)
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// ReadFrame reads a 4-byte big-endian length-prefixed payload, rejecting frames above maxBytes
// before allocating the payload slice.
func ReadFrame(r io.Reader, maxBytes uint32) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > maxBytes {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, maxBytes)
	}
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
