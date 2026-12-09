package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
)

type storedIdentityKey struct {
	Alg     string `json:"alg"`
	SeedHex string `json:"seed_hex"`
}

type storedEncryptedAdminKey struct {
	Alg       string `json:"alg"`
	SaltHex   string `json:"salt_hex"`
	NonceHex  string `json:"nonce_hex"`
	CipherHex string `json:"cipher_hex"`
	MemoryKiB uint32 `json:"memory_kib"`
	Passes    uint32 `json:"passes"`
	Lanes     uint8  `json:"lanes"`
}

// SaveIdentityKey generates or saves an Ed25519 identity key to path with 0600 permissions.
func SaveIdentityKey(path string, id *Identity) error {
	if id == nil || id.Alg != AlgEd25519 {
		return errors.New("only ed25519 identity key persistence is supported")
	}
	priv, ok := id.Signer.(ed25519.PrivateKey)
	if !ok {
		return errors.New("unexpected identity signer type")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	rec := storedIdentityKey{
		Alg:     id.Alg,
		SeedHex: hex.EncodeToString(priv.Seed()),
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// LoadIdentityKey loads an Ed25519 identity key from path.
func LoadIdentityKey(path string) (*Identity, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rec storedIdentityKey
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, err
	}
	if rec.Alg != AlgEd25519 {
		return nil, fmt.Errorf("unsupported stored alg %q", rec.Alg)
	}
	seed, err := hex.DecodeString(rec.SeedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid stored identity seed")
	}
	return NewIdentityFromSigner(AlgEd25519, ed25519.NewKeyFromSeed(seed))
}

// SaveEncryptedAdminKey saves an Ed25519 admin key encrypted with Argon2id + AES-256-GCM (0600).
func SaveEncryptedAdminKey(path string, priv ed25519.PrivateKey, passphrase string) error {
	if len(passphrase) < MinLockPasswordLen {
		return fmt.Errorf("admin key passphrase must be at least %d characters", MinLockPasswordLen)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	aesKey := argon2.IDKey([]byte(passphrase), salt, DefaultArgon2Passes, DefaultArgon2MemoryKiB, DefaultArgon2Lanes, 32)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, priv.Seed(), []byte("mesh-admin-key-v1"))
	rec := storedEncryptedAdminKey{
		Alg:       AlgEd25519,
		SaltHex:   hex.EncodeToString(salt),
		NonceHex:  hex.EncodeToString(nonce),
		CipherHex: hex.EncodeToString(ct),
		MemoryKiB: DefaultArgon2MemoryKiB,
		Passes:    DefaultArgon2Passes,
		Lanes:     DefaultArgon2Lanes,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// LoadEncryptedAdminKey decrypts an Argon2id + AES-256-GCM protected admin key.
func LoadEncryptedAdminKey(path, passphrase string) (ed25519.PrivateKey, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var rec storedEncryptedAdminKey
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, nil, err
	}
	if rec.Alg != AlgEd25519 {
		return nil, nil, fmt.Errorf("unsupported admin key alg %q", rec.Alg)
	}
	salt, err := hex.DecodeString(rec.SaltHex)
	if err != nil {
		return nil, nil, err
	}
	if err := ValidateArgon2Params(rec.MemoryKiB, rec.Passes, rec.Lanes, len(salt)); err != nil {
		return nil, nil, err
	}
	nonce, err := hex.DecodeString(rec.NonceHex)
	if err != nil {
		return nil, nil, err
	}
	ct, err := hex.DecodeString(rec.CipherHex)
	if err != nil {
		return nil, nil, err
	}
	aesKey := argon2.IDKey([]byte(passphrase), salt, rec.Passes, rec.MemoryKiB, rec.Lanes, 32)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	seed, err := gcm.Open(nil, nonce, ct, []byte("mesh-admin-key-v1"))
	if err != nil {
		return nil, nil, errors.New("wrong passphrase or corrupted admin key")
	}
	if len(seed) != ed25519.SeedSize {
		return nil, nil, errors.New("invalid decrypted admin seed")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := make([]byte, ed25519.PublicKeySize)
	copy(pub, priv.Public().(ed25519.PublicKey))
	return priv, pub, nil
}
