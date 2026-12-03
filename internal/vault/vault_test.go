package vault

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func fastKDF() KDF {
	k := DefaultKDF()
	k.Time, k.MemoryKiB, k.Threads = 1, 1024, 1
	return k
}

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.cpass")
	f, key, err := New([]byte("correct horse"), fastKDF())
	if err != nil {
		t.Fatal(err)
	}
	s := Secrets{"API_KEY": {Value: "s3cr3t", Updated: time.Now()}}
	if err := f.Encrypt(key, s); err != nil {
		t.Fatal(err)
	}
	if err := f.Save(path); err != nil {
		t.Fatal(err)
	}

	g, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := g.Unlock([]byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := g.Decrypt(k2)
	if err != nil {
		t.Fatal(err)
	}
	if got["API_KEY"].Value != "s3cr3t" {
		t.Fatalf("got %q", got["API_KEY"].Value)
	}
}

func TestWrongPassphrase(t *testing.T) {
	f, _, err := New([]byte("right"), fastKDF())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Unlock([]byte("wrong")); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("want ErrBadPassphrase, got %v", err)
	}
}

func TestWrongKey(t *testing.T) {
	f, _, err := New([]byte("pw"), fastKDF())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Decrypt(make([]byte, keyLen)); !errors.Is(err, ErrBadKey) {
		t.Fatalf("want ErrBadKey, got %v", err)
	}
}

func TestChangePassphraseKeepsKey(t *testing.T) {
	f, key, err := New([]byte("old"), fastKDF())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ChangePassphrase(key, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Unlock([]byte("old")); !errors.Is(err, ErrBadPassphrase) {
		t.Fatal("old passphrase still works")
	}
	k2, err := f.Unlock([]byte("new"))
	if err != nil {
		t.Fatal(err)
	}
	if string(k2) != string(key) {
		t.Fatal("vault key changed")
	}
}

func TestTamperDetected(t *testing.T) {
	f, key, err := New([]byte("pw"), fastKDF())
	if err != nil {
		t.Fatal(err)
	}
	f.Data[len(f.Data)-1] ^= 1
	if _, err := f.Decrypt(key); err == nil {
		t.Fatal("tampered data decrypted")
	}
}

func TestIDBoundToCiphertext(t *testing.T) {
	f, key, err := New([]byte("pw"), fastKDF())
	if err != nil {
		t.Fatal(err)
	}
	f.ID = "0000"
	if _, err := f.Decrypt(key); err == nil {
		t.Fatal("ciphertext not bound to vault id")
	}
}
