package core

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/tyler-smith/go-bip39"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	RecoveryHKDFInfo   = "mesh-recovery-ed25519-v1"
	AdminPoPPrefix     = "mesh-admin-pop-v1"
	MinLockPasswordLen = 12

	DefaultArgon2MemoryKiB uint32 = 64 * 1024
	MinArgon2MemoryKiB     uint32 = 32 * 1024
	MaxArgon2MemoryKiB     uint32 = 128 * 1024
	DefaultArgon2Passes    uint32 = 3
	MinArgon2Passes        uint32 = 3
	MaxArgon2Passes        uint32 = 10
	DefaultArgon2Lanes     uint8  = 4
	MinArgon2Lanes         uint8  = 1
	MaxArgon2Lanes         uint8  = 8
)

// SignApp signs msg using the spec's fixed application-level signature format:
// Ed25519: 64 raw bytes; P-256: 64 raw bytes r || s (IEEE P1363).
func SignApp(alg string, signer crypto.Signer, msg []byte) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("nil signer")
	}
	switch alg {
	case AlgEd25519:
		sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			return nil, err
		}
		if len(sig) != ed25519.SignatureSize {
			return nil, fmt.Errorf("unexpected ed25519 signature size %d", len(sig))
		}
		return sig, nil
	case AlgP256:
		priv, ok := signer.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("p256 signer must be *ecdsa.PrivateKey")
		}
		digest := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
		if err != nil {
			return nil, err
		}
		out := make([]byte, 64)
		r.FillBytes(out[0:32])
		s.FillBytes(out[32:64])
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", alg)
	}
}

// VerifyApp verifies an application-level signature (64 raw bytes) against canonical pubBytes.
func VerifyApp(alg string, pubBytes, msg, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	switch alg {
	case AlgEd25519:
		if len(pubBytes) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sig)
	case AlgP256:
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pubBytes)
		if err != nil {
			return false
		}
		digest := sha256.Sum256(msg)
		r := new(big.Int).SetBytes(sig[0:32])
		s := new(big.Int).SetBytes(sig[32:64])
		return ecdsa.Verify(pub, digest[:], r, s)
	default:
		return false
	}
}

// ComputeJoinCode computes the 6-digit join code from:
// SHA-256(token_16B || new_alg || 0x3A || new_pub_bytes || admin_device_id_32B).
func ComputeJoinCode(token16 []byte, newAlg string, newPubBytes, adminDeviceID32 []byte) (string, error) {
	if len(token16) != 16 {
		return "", fmt.Errorf("invalid join token length %d", len(token16))
	}
	if len(adminDeviceID32) != 32 {
		return "", fmt.Errorf("invalid admin device ID length %d", len(adminDeviceID32))
	}
	h := sha256.New()
	_, _ = h.Write(token16)
	_, _ = h.Write([]byte(newAlg))
	_, _ = h.Write([]byte{0x3A})
	_, _ = h.Write(newPubBytes)
	_, _ = h.Write(adminDeviceID32)
	sum := h.Sum(nil)
	val := binary.BigEndian.Uint32(sum[0:4]) % 1_000_000
	return fmt.Sprintf("%06d", val), nil
}

// FingerprintWords maps the first 88 bits of SHA-256(alg || 0x3A || pubBytes)
// to 8 words from the official BIP-39 English wordlist.
func FingerprintWords(alg string, pubBytes []byte) ([]string, error) {
	wordlist := bip39.GetWordList()
	if len(wordlist) != 2048 {
		return nil, fmt.Errorf("unexpected BIP-39 wordlist size %d", len(wordlist))
	}
	h := sha256.New()
	_, _ = h.Write([]byte(alg))
	_, _ = h.Write([]byte{0x3A})
	_, _ = h.Write(pubBytes)
	sum := h.Sum(nil) // 256 bits >= 88 bits

	words := make([]string, 8)
	for i := range 8 {
		bitPos := i * 11
		var idx uint16
		for b := range 11 {
			byteIdx := (bitPos + b) / 8
			bitInByte := 7 - ((bitPos + b) % 8)
			bit := (sum[byteIdx] >> bitInByte) & 1
			idx = (idx << 1) | uint16(bit)
		}
		words[i] = wordlist[idx]
	}
	return words, nil
}

// GenerateEmergencyKey generates 32 random bytes, encodes them as 24 BIP-39 words,
// and derives the Ed25519 recovery keypair via HKDF-SHA256.
func GenerateEmergencyKey() (words string, priv ed25519.PrivateKey, pub []byte, err error) {
	entropy := make([]byte, 32)
	if _, err := rand.Read(entropy); err != nil {
		return "", nil, nil, err
	}
	mnemonic, err := bip39.NewMnemonic(entropy)
	if err != nil {
		return "", nil, nil, err
	}
	priv, pub, err = DeriveEmergencyKeyFromWords(mnemonic)
	if err != nil {
		return "", nil, nil, err
	}
	return mnemonic, priv, pub, nil
}

// DeriveEmergencyKeyFromWords verifies the 24-word BIP-39 mnemonic checksum and derives
// the Ed25519 recovery keypair via HKDF-SHA256.
func DeriveEmergencyKeyFromWords(mnemonic string) (ed25519.PrivateKey, []byte, error) {
	entropy, err := bip39.EntropyFromMnemonic(mnemonic)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid recovery words: %w", err)
	}
	if len(entropy) != 32 {
		return nil, nil, fmt.Errorf("recovery words must encode 32 bytes, got %d", len(entropy))
	}
	r := hkdf.New(sha256.New, entropy, nil, []byte(RecoveryHKDFInfo))
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(r, seed); err != nil {
		return nil, nil, err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := make([]byte, ed25519.PublicKeySize)
	copy(pub, priv.Public().(ed25519.PublicKey))
	return priv, pub, nil
}

// ValidateArgon2Params enforces manifest bounds on Argon2id lock parameters.
func ValidateArgon2Params(memoryKiB, passes uint32, lanes uint8, saltLen int) error {
	if memoryKiB < MinArgon2MemoryKiB || memoryKiB > MaxArgon2MemoryKiB {
		return fmt.Errorf("argon2 memory %d KiB out of bounds [%d..%d]", memoryKiB, MinArgon2MemoryKiB, MaxArgon2MemoryKiB)
	}
	if passes < MinArgon2Passes || passes > MaxArgon2Passes {
		return fmt.Errorf("argon2 passes %d out of bounds [%d..%d]", passes, MinArgon2Passes, MaxArgon2Passes)
	}
	if lanes < MinArgon2Lanes || lanes > MaxArgon2Lanes {
		return fmt.Errorf("argon2 lanes %d out of bounds [%d..%d]", lanes, MinArgon2Lanes, MaxArgon2Lanes)
	}
	if saltLen != 16 && saltLen != 32 {
		return fmt.Errorf("invalid argon2 salt length %d (must be 16 or 32)", saltLen)
	}
	return nil
}

// DeriveLockKey derives the Ed25519 lock keypair from password and salt using Argon2id.
func DeriveLockKey(password string, salt []byte, passes, memoryKiB uint32, lanes uint8) (ed25519.PrivateKey, []byte, error) {
	if len(password) < MinLockPasswordLen {
		return nil, nil, fmt.Errorf("lock password must be at least %d characters", MinLockPasswordLen)
	}
	if err := ValidateArgon2Params(memoryKiB, passes, lanes, len(salt)); err != nil {
		return nil, nil, err
	}
	seed := argon2.IDKey([]byte(password), salt, passes, memoryKiB, lanes, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := make([]byte, ed25519.PublicKeySize)
	copy(pub, priv.Public().(ed25519.PublicKey))
	return priv, pub, nil
}

// AdminProofOfPossession builds the PoP signing input for promoting a member to admin:
// "mesh-admin-pop-v1" || group_id_16B || device_id_32B || admin_pub.
func AdminProofOfPossessionInput(groupID16, deviceID32, adminPub []byte) []byte {
	out := make([]byte, 0, len(AdminPoPPrefix)+len(groupID16)+len(deviceID32)+len(adminPub))
	out = append(out, AdminPoPPrefix...)
	out = append(out, groupID16...)
	out = append(out, deviceID32...)
	out = append(out, adminPub...)
	return out
}
