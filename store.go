package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/sidpremkumar/cpass/internal/keychain"
	"github.com/sidpremkumar/cpass/internal/vault"
	"golang.org/x/term"
)

const (
	keychainService = "cpass"
	vaultFileName   = "vault.cpass"
	minPassphrase   = 8
)

var nameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

var errNoTTY = errors.New("a passphrase is needed but stdin is not a terminal")

func validName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("%q is not a valid environment variable name (use letters, digits, underscore)", name)
	}
	return nil
}

func home() string {
	h, err := os.UserHomeDir()
	if err != nil {
		fatalf("cannot find home directory: %v", err)
	}
	return h
}

func icloudDir() string {
	return filepath.Join(home(), "Library", "Mobile Documents", "com~apple~CloudDocs")
}

func icloudVaultPath() string {
	return filepath.Join(icloudDir(), "CPass", vaultFileName)
}

func localVaultPath() string {
	return filepath.Join(home(), ".cpass", vaultFileName)
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// resolveVaultPath picks the vault location. Order: $CPASS_VAULT, an existing
// iCloud Drive vault, an existing local vault, then (for init) iCloud Drive
// if it is available, otherwise ~/.cpass.
func resolveVaultPath() (path string, isICloud bool) {
	if p := os.Getenv("CPASS_VAULT"); p != "" {
		return p, false
	}
	switch {
	case exists(icloudVaultPath()):
		return icloudVaultPath(), true
	case exists(localVaultPath()):
		return localVaultPath(), false
	case exists(icloudDir()):
		return icloudVaultPath(), true
	default:
		return localVaultPath(), false
	}
}

func promptSecret(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errNoTTY
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return b, err
}

// store is an unlocked vault.
type store struct {
	path    string
	file    *vault.File
	key     []byte
	secrets vault.Secrets
}

func loadFile() (string, *vault.File, error) {
	path, _ := resolveVaultPath()
	f, err := vault.Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// iCloud Drive may have evicted the file and left a placeholder.
			placeholder := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".icloud")
			if exists(placeholder) {
				return path, nil, fmt.Errorf("the vault is still downloading from iCloud (%s); wait a moment and retry, or run: brctl download %q", placeholder, filepath.Dir(path))
			}
			return path, nil, fmt.Errorf("no vault found at %s; run `cpass init` first (or `cpass unlock` after it syncs from another Mac)", path)
		}
		return path, nil, err
	}
	return path, f, nil
}

// openStore loads the vault and unlocks it with the key cached in the
// keychain, prompting for the passphrase if this Mac has not cached it yet.
func openStore() (*store, error) {
	path, f, err := loadFile()
	if err != nil {
		return nil, err
	}
	key, err := keychain.Get(keychainService, f.ID)
	if errors.Is(err, keychain.ErrNotFound) {
		key, err = unlockWithPassphrase(f)
	}
	if err != nil {
		return nil, err
	}
	secrets, err := f.Decrypt(key)
	if errors.Is(err, vault.ErrBadKey) {
		// Cached key is stale (for example the vault was re-created).
		_ = keychain.Delete(keychainService, f.ID)
		return nil, errors.New("the cached key no longer matches this vault; run `cpass unlock`")
	}
	if err != nil {
		return nil, err
	}
	return &store{path: path, file: f, key: key, secrets: secrets}, nil
}

func unlockWithPassphrase(f *vault.File) ([]byte, error) {
	pw, err := promptSecret("Vault passphrase: ")
	if err != nil {
		if errors.Is(err, errNoTTY) {
			return nil, errors.New("this Mac has not unlocked the vault yet; run `cpass unlock` in a terminal")
		}
		return nil, err
	}
	key, err := f.Unlock(pw)
	if err != nil {
		return nil, err
	}
	if err := keychain.Set(keychainService, f.ID, "cpass vault key", key); err != nil {
		return nil, err
	}
	return key, nil
}

// save re-reads the vault from disk first so a change that iCloud synced in
// since we opened it isn't silently overwritten, then applies mutate.
func (s *store) update(mutate func(vault.Secrets) error) error {
	f, err := vault.Load(s.path)
	if err != nil {
		return err
	}
	if f.ID != s.file.ID {
		return errors.New("the vault was replaced on disk while cpass was running; retry")
	}
	secrets, err := f.Decrypt(s.key)
	if err != nil {
		return err
	}
	if err := mutate(secrets); err != nil {
		return err
	}
	if err := f.Encrypt(s.key, secrets); err != nil {
		return err
	}
	if err := f.Save(s.path); err != nil {
		return err
	}
	s.file, s.secrets = f, secrets
	return nil
}
