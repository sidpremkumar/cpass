package main

import (
	"strings"
	"testing"
)

func TestParseDotenv(t *testing.T) {
	in := `
# comment
export A=1
B = two words # trailing comment
C='lit $X "q"'
D="line1\nline2 \"q\""
E=
`
	got, err := parseDotenv(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"A": "1",
		"B": "two words",
		"C": `lit $X "q"`,
		"D": "line1\nline2 \"q\"",
		"E": "",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
}

func TestParseDotenvRejectsBadName(t *testing.T) {
	if _, err := parseDotenv(strings.NewReader("1BAD=x\n")); err == nil {
		t.Fatal("expected error")
	}
}

func TestShQuote(t *testing.T) {
	if got := shQuote(`it's`); got != `'it'\''s'` {
		t.Fatalf("got %s", got)
	}
}
