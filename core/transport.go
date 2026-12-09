package core

import (
	"context"
	"io"
	"net"
	"time"
)

// Transport abstracts the underlying encrypted peer transport (Trust Rule 4).
type Transport interface {
	Dial(ctx context.Context, addr string) (Conn, error)
	Listen(ctx context.Context, addr string) (Listener, error)
	Close() error
}

// Listener accepts authenticated peer connections.
type Listener interface {
	Accept(ctx context.Context) (Conn, error)
	Addr() net.Addr
	Close() error
}

// Conn represents an authenticated mutual-TLS connection to a peer device.
type Conn interface {
	OpenStreamSync(ctx context.Context) (Stream, error)
	AcceptStream(ctx context.Context) (Stream, error)
	PeerDeviceID() string
	RemoteAddr() net.Addr
	Close() error
}

// Stream represents a bidirectional typed stream with reset support.
type Stream interface {
	io.ReadWriteCloser
	Reset(code uint64)
	SetDeadline(t time.Time) error
}
