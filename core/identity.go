package core

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

const (
	AlgEd25519 = "ed25519"
	AlgP256    = "p256"
	alpnProto  = "mymesh-v1"
)

var (
	certNotBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	certNotAfter  = time.Date(2099, 12, 31, 23, 59, 59, 0, time.UTC)
)

// Identity holds a device's identity keypair, canonical public key bytes, and Device ID.
type Identity struct {
	Alg      string
	Signer   crypto.Signer
	PubBytes []byte
	DeviceID string
	Cert     tls.Certificate
}

// GenerateIdentity creates a new device identity keypair using crypto/rand.
func GenerateIdentity(alg string) (*Identity, error) {
	var signer crypto.Signer
	switch alg {
	case AlgEd25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519 key: %w", err)
		}
		signer = priv
	case AlgP256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate p256 key: %w", err)
		}
		signer = priv
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
	return NewIdentityFromSigner(alg, signer)
}

// NewIdentityFromSigner wraps an existing crypto.Signer into a device Identity
// with a self-signed X.509 container certificate (fixed validity 2020..2099).
func NewIdentityFromSigner(alg string, signer crypto.Signer) (*Identity, error) {
	if signer == nil {
		return nil, errors.New("nil signer")
	}
	pubBytes, derivedAlg, err := CanonicalPubKeyBytes(signer.Public())
	if err != nil {
		return nil, err
	}
	if alg != "" && alg != derivedAlg {
		return nil, fmt.Errorf("algorithm mismatch: got %q, key is %q", alg, derivedAlg)
	}
	deviceID := ComputeDeviceID(derivedAlg, pubBytes)

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             certNotBefore,
		NotAfter:              certNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return nil, fmt.Errorf("create self-signed cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse self-signed cert: %w", err)
	}

	return &Identity{
		Alg:      derivedAlg,
		Signer:   signer,
		PubBytes: pubBytes,
		DeviceID: deviceID,
		Cert: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  signer,
			Leaf:        leaf,
		},
	}, nil
}

// CanonicalPubKeyBytes returns the spec-defined raw public key bytes and alg name.
func CanonicalPubKeyBytes(pub crypto.PublicKey) ([]byte, string, error) {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return nil, "", errors.New("invalid ed25519 public key length")
		}
		out := make([]byte, len(k))
		copy(out, k)
		return out, AlgEd25519, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, "", errors.New("unsupported ECDSA curve (only P-256 allowed)")
		}
		ecdhKey, err := k.ECDH()
		if err != nil {
			return nil, "", fmt.Errorf("encode p256 public key: %w", err)
		}
		return ecdhKey.Bytes(), AlgP256, nil
	default:
		return nil, "", fmt.Errorf("unsupported public key type %T", pub)
	}
}

// ComputeDeviceID computes lowercase hex SHA-256(alg || 0x3A || pubkey_bytes).
func ComputeDeviceID(alg string, pubBytes []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(alg))
	_, _ = h.Write([]byte{0x3A})
	_, _ = h.Write(pubBytes)
	return hex.EncodeToString(h.Sum(nil))
}

// PeerSet tracks allowed peer Device IDs for TLS 1.3 mutual authentication.
type PeerSet struct {
	mu    sync.RWMutex
	peers map[string]struct{}
}

// NewPeerSet creates a PeerSet initialized with the given allowed Device IDs.
func NewPeerSet(deviceIDs ...string) *PeerSet {
	m := make(map[string]struct{}, len(deviceIDs))
	for _, id := range deviceIDs {
		if id != "" {
			m[id] = struct{}{}
		}
	}
	return &PeerSet{peers: m}
}

// Contains reports whether deviceID is in the allowed peer set.
func (ps *PeerSet) Contains(deviceID string) bool {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	_, ok := ps.peers[deviceID]
	return ok
}

// Replace atomically updates the allowed peer Device IDs from a new manifest.
func (ps *PeerSet) Replace(deviceIDs ...string) {
	m := make(map[string]struct{}, len(deviceIDs))
	for _, id := range deviceIDs {
		if id != "" {
			m[id] = struct{}{}
		}
	}
	ps.mu.Lock()
	ps.peers = m
	ps.mu.Unlock()
}

// MutualTLSConfig builds a TLS 1.3-only config with mutual auth and manifest-based peer key verification.
// Per S17/S19, CA and certificate date checks are skipped and replaced by VerifyPeerCertificate.
func MutualTLSConfig(id *Identity, allowed *PeerSet) (*tls.Config, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	if allowed == nil {
		return nil, errors.New("nil peer set")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{id.Cert},
		ClientAuth:         tls.RequireAnyClientCert, // Require client cert; VerifyPeerCertificate enforces manifest key check (S17).
		InsecureSkipVerify: true,                     // Allowed by S17 only together with VerifyPeerCertificate.
		NextProtos:         []string{alpnProto},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) != 1 {
				return errors.New("expected exactly one peer certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return errors.New("invalid peer certificate")
			}
			pubBytes, alg, err := CanonicalPubKeyBytes(cert.PublicKey)
			if err != nil {
				return errors.New("unsupported peer key")
			}
			peerID := ComputeDeviceID(alg, pubBytes)
			if !allowed.Contains(peerID) {
				return errors.New("unknown or revoked peer key")
			}
			return nil
		},
	}, nil
}

// PeerDeviceIDFromTLS extracts the authenticated peer's Device ID from a completed TLS state.
func PeerDeviceIDFromTLS(state tls.ConnectionState) (string, error) {
	if len(state.PeerCertificates) == 0 {
		return "", errors.New("no peer certificate")
	}
	pubBytes, alg, err := CanonicalPubKeyBytes(state.PeerCertificates[0].PublicKey)
	if err != nil {
		return "", err
	}
	return ComputeDeviceID(alg, pubBytes), nil
}
