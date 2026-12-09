package core

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	defaultHandshakeTimeout = 10 * time.Second
	defaultIdleTimeout      = 60 * time.Second
)

// QUICTransport implements Transport using quic-go with TLS 1.3 mutual authentication.
type QUICTransport struct {
	tlsConf *tls.Config
	qConf   *quic.Config

	mu        sync.Mutex
	listeners []*quic.Listener
	closed    bool
}

// NewQUICTransport creates a Transport using the given mutual-TLS config.
func NewQUICTransport(tlsConf *tls.Config) (*QUICTransport, error) {
	if tlsConf == nil {
		return nil, errors.New("nil tls config")
	}
	return &QUICTransport{
		tlsConf: tlsConf,
		qConf: &quic.Config{
			HandshakeIdleTimeout: defaultHandshakeTimeout,
			MaxIdleTimeout:       defaultIdleTimeout,
			KeepAlivePeriod:      15 * time.Second,
		},
	}, nil
}

// Dial establishes an authenticated QUIC connection to addr.
func (t *QUICTransport) Dial(ctx context.Context, addr string) (Conn, error) {
	qConn, err := quic.DialAddr(ctx, addr, t.tlsConf.Clone(), t.qConf)
	if err != nil {
		return nil, err
	}
	peerID, err := PeerDeviceIDFromTLS(qConn.ConnectionState().TLS)
	if err != nil {
		_ = qConn.CloseWithError(1, "invalid peer identity")
		return nil, err
	}
	return &quicConn{conn: qConn, peerID: peerID}, nil
}

// Listen binds a QUIC listener on addr.
func (t *QUICTransport) Listen(_ context.Context, addr string) (Listener, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errors.New("transport closed")
	}
	t.mu.Unlock()

	ln, err := quic.ListenAddr(addr, t.tlsConf.Clone(), t.qConf)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.listeners = append(t.listeners, ln)
	t.mu.Unlock()
	return &quicListener{ln: ln}, nil
}

// Close closes all active listeners created by this transport.
func (t *QUICTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed = true
	var firstErr error
	for _, ln := range t.listeners {
		if err := ln.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	t.listeners = nil
	return firstErr
}

type quicListener struct {
	ln *quic.Listener
}

func (l *quicListener) Accept(ctx context.Context) (Conn, error) {
	qConn, err := l.ln.Accept(ctx)
	if err != nil {
		return nil, err
	}
	peerID, err := PeerDeviceIDFromTLS(qConn.ConnectionState().TLS)
	if err != nil {
		_ = qConn.CloseWithError(1, "invalid peer identity")
		return nil, err
	}
	return &quicConn{conn: qConn, peerID: peerID}, nil
}

func (l *quicListener) Addr() net.Addr { return l.ln.Addr() }
func (l *quicListener) Close() error  { return l.ln.Close() }

type quicConn struct {
	conn   *quic.Conn
	peerID string
}

func (c *quicConn) OpenStreamSync(ctx context.Context) (Stream, error) {
	s, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStream{s: s}, nil
}

func (c *quicConn) AcceptStream(ctx context.Context) (Stream, error) {
	s, err := c.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStream{s: s}, nil
}

func (c *quicConn) PeerDeviceID() string { return c.peerID }
func (c *quicConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
func (c *quicConn) Close() error         { return c.conn.CloseWithError(0, "closing") }

type quicStream struct {
	s *quic.Stream
}

func (qs *quicStream) Read(p []byte) (int, error)       { return qs.s.Read(p) }
func (qs *quicStream) Write(p []byte) (int, error)      { return qs.s.Write(p) }
func (qs *quicStream) Close() error                     { return qs.s.Close() }
func (qs *quicStream) SetDeadline(t time.Time) error    { return qs.s.SetDeadline(t) }
func (qs *quicStream) Reset(code uint64) {
	qs.s.CancelRead(quic.StreamErrorCode(code))
	qs.s.CancelWrite(quic.StreamErrorCode(code))
}
