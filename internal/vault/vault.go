// Package vault implements cpass's encrypted vault file.
//
// Layout: a random 256-bit vault key encrypts the secrets (AES-256-GCM).
// The vault key is itself wrapped with a key derived from the user's
// passphrase (Argon2id). Both ciphertexts live in one JSON file, so the file
// can sit in iCloud Drive and sync between Macs without exposing anything.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	formatName    = "cpass-vault"
	formatVersion = 1
	keyLen        = 32
)

// ErrBadPassphrase means the passphrase could not unwrap the vault key.
var ErrBadPassphrase = errors.New("incorrect passphrase")

// ErrBadKey means the given vault key could not decrypt the secrets.
var ErrBadKey = errors.New("vault key does not match this vault")

// KDF holds Argon2id parameters.
type KDF struct {
	Name      string `json:"name"`
	Salt      []byte `json:"salt"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// DefaultKDF returns production Argon2id parameters with a fresh salt.
func DefaultKDF() KDF {
	return KDF{Name: "argon2id", Salt: randBytes(16), Time: 3, MemoryKiB: 64 * 1024, Threads: 4}
}

// File is the on-disk vault.
type File struct {
	Format     string    `json:"format"`
	Version    int       `json:"version"`
	ID         string    `json:"id"`
	Created    time.Time `json:"created"`
	KDF        KDF       `json:"kdf"`
	WrappedKey []byte    `json:"wrapped_key"`
	Data       []byte    `json:"data"`
}

// Secret is one stored value.
type Secret struct {
	Value   string    `json:"value"`
	Updated time.Time `json:"updated"`
}

// Secrets maps environment-variable names to values.
type Secrets map[string]Secret

// Names returns the secret names in sorted order.
func (s Secrets) Names() []string {
	names := make([]string, 0, len(s))
	for k := range s {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// New creates a vault protected by passphrase and returns it with its key.
func New(passphrase []byte, kdf KDF) (*File, []byte, error) {
	f := &File{
		Format:  formatName,
		Version: formatVersion,
		ID:      hex.EncodeToString(randBytes(16)),
		Created: time.Now().UTC(),
		KDF:     kdf,
	}
	key := randBytes(keyLen)
	if err := f.wrap(passphrase, key); err != nil {
		return nil, nil, err
	}
	if err := f.Encrypt(key, Secrets{}); err != nil {
		return nil, nil, err
	}
	return f, key, nil
}

// Load reads and validates a vault file.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s is not a cpass vault: %w", path, err)
	}
	if f.Format != formatName {
		return nil, fmt.Errorf("%s is not a cpass vault", path)
	}
	if f.Version != formatVersion {
		return nil, fmt.Errorf("vault format version %d is not supported by this cpass; try upgrading", f.Version)
	}
	return &f, nil
}

// Save writes the vault atomically (temp file + rename in the same directory).
func (f *File) Save(path string) error {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cpass-tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Unlock derives the passphrase key and unwraps the vault key.
func (f *File) Unlock(passphrase []byte) ([]byte, error) {
	kek, err := f.deriveKEK(passphrase)
	if err != nil {
		return nil, err
	}
	key, err := open(kek, f.WrappedKey, f.aad("key"))
	if err != nil {
		return nil, ErrBadPassphrase
	}
	return key, nil
}

// ChangePassphrase re-wraps the vault key under a new passphrase.
// The vault key (and therefore every Mac's cached key) stays the same.
func (f *File) ChangePassphrase(key, newPassphrase []byte) error {
	if _, err := f.Decrypt(key); err != nil {
		return err
	}
	f.KDF.Salt = randBytes(16)
	return f.wrap(newPassphrase, key)
}

// Decrypt returns the secrets using the vault key.
func (f *File) Decrypt(key []byte) (Secrets, error) {
	pt, err := open(key, f.Data, f.aad("data"))
	if err != nil {
		return nil, ErrBadKey
	}
	s := Secrets{}
	if err := json.Unmarshal(pt, &s); err != nil {
		return nil, fmt.Errorf("vault contents are corrupt: %w", err)
	}
	return s, nil
}

// Encrypt replaces the vault contents.
func (f *File) Encrypt(key []byte, s Secrets) error {
	pt, err := json.Marshal(s)
	if err != nil {
		return err
	}
	ct, err := seal(key, pt, f.aad("data"))
	if err != nil {
		return err
	}
	f.Data = ct
	return nil
}

func (f *File) wrap(passphrase, key []byte) error {
	kek, err := f.deriveKEK(passphrase)
	if err != nil {
		return err
	}
	wk, err := seal(kek, key, f.aad("key"))
	if err != nil {
		return err
	}
	f.WrappedKey = wk
	return nil
}

func (f *File) deriveKEK(passphrase []byte) ([]byte, error) {
	if f.KDF.Name != "argon2id" {
		return nil, fmt.Errorf("unsupported KDF %q", f.KDF.Name)
	}
	if len(f.KDF.Salt) < 16 || f.KDF.Time == 0 || f.KDF.MemoryKiB == 0 || f.KDF.Threads == 0 {
		return nil, errors.New("vault has invalid KDF parameters")
	}
	return argon2.IDKey(passphrase, f.KDF.Salt, f.KDF.Time, f.KDF.MemoryKiB, f.KDF.Threads, keyLen), nil
}

func (f *File) aad(purpose string) []byte {
	return []byte(fmt.Sprintf("%s/v%d/%s/%s", formatName, f.Version, f.ID, purpose))
}

func seal(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := randBytes(gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func open(key, ciphertext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("invalid key length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return b
}
