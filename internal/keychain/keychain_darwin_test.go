package keychain

import (
	"bytes"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	const svc, acct = "cpass-test", "roundtrip"
	_ = Delete(svc, acct)
	t.Cleanup(func() { _ = Delete(svc, acct) })

	if _, err := Get(svc, acct); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
	if err := Set(svc, acct, "cpass test", []byte("one")); err != nil {
		t.Skipf("keychain unavailable here: %v", err)
	}
	if err := Set(svc, acct, "cpass test", []byte("two\x00bin")); err != nil {
		t.Fatal(err)
	}
	got, err := Get(svc, acct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte("two\x00bin")) {
		t.Fatalf("got %q", got)
	}
	if err := Delete(svc, acct); err != nil {
		t.Fatal(err)
	}
	if err := Delete(svc, acct); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound on second delete, got %v", err)
	}
}
