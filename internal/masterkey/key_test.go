package masterkey

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
)

// vector is one entry of testdata/vectors.json. The file was computed from the formulas in the design with another
// implementation (Python), not with this package.
type vector struct {
	Key, ID, Text string
}

func vectors(t testing.TB) []vector {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []vector
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v) == 0 {
		t.Fatal("no vectors")
	}
	return v
}

func fromHex(t testing.TB, s string) Key {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	k, err := New(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKnownAnswers(t *testing.T) {
	for _, v := range vectors(t) {
		k := fromHex(t, v.Key)
		if got := k.ID().String(); got != v.ID {
			t.Errorf("key ID %s, want %s", got, v.ID)
		}
		if got := string(k.Text()); got != v.Text {
			t.Errorf("text form %s, want %s", got, v.Text)
		}
		parsed, err := Parse([]byte(v.Text))
		if err != nil {
			t.Errorf("Parse(%s): %v", v.Text, err)
		} else if !bytes.Equal(parsed.Bytes(), k.Bytes()) {
			t.Errorf("Parse(%s) returned another key", v.Text)
		}
	}
}

func TestGenerate(t *testing.T) {
	a, b := Generate(), Generate()
	if a.Empty() || b.Empty() || len(a.Bytes()) != Size {
		t.Error("a generated key is empty")
	}
	if bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Error("two generated keys are equal")
	}
}

func TestNew(t *testing.T) {
	for _, tt := range []struct {
		name string
		raw  []byte
		ok   bool
	}{
		{"valid", bytes.Repeat([]byte{7}, Size), true},
		{"nil", nil, false},
		{"short", bytes.Repeat([]byte{7}, Size-1), false},
		{"long", bytes.Repeat([]byte{7}, Size+1), false},
		{"zeros", make([]byte, Size), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			k, err := New(tt.raw)
			if (err == nil) != tt.ok || k.Empty() == tt.ok {
				t.Errorf("empty %v, error %v", k.Empty(), err)
			}
			if !bytes.Equal(tt.raw, make([]byte, len(tt.raw))) {
				t.Error("the buffer was not overwritten")
			}
		})
	}
}

func TestWipe(t *testing.T) {
	k := Generate()
	other := k
	b := k.Bytes()
	k.Wipe()
	if !k.Empty() || !other.Empty() || !bytes.Equal(b, make([]byte, Size)) {
		t.Error("the key was not overwritten everywhere")
	}
	var none Key
	none.Wipe()
	if !none.Empty() || none.Bytes() != nil {
		t.Error("the zero value holds a key")
	}
}

func TestRedaction(t *testing.T) {
	k := fromHex(t, strings.Repeat("41", Size)) // the letter A, which would also be visible as text
	type outer struct {
		Exported Key
		hidden   Key
	}
	values := []any{k, &k, outer{k, k}, &outer{k, k}, []Key{k}, map[string]Key{"k": k}}

	var out bytes.Buffer
	for _, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%b", "%o", "%08v"} {
			fmt.Fprintf(&out, verb+"\n", v)
		}
		j, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out.Write(j)
		slog.New(slog.NewJSONHandler(&out, nil)).Info("m", "k", v)
		slog.New(slog.NewTextHandler(&out, nil)).Info("m", "k", v)
	}
	fmt.Fprintln(&out, k.String(), k.GoString(), k.LogValue(), errors.New(fmt.Sprint(k)))

	// The patterns are long enough not to appear in an address or a time by chance.
	for _, leak := range []string{"AAAAAAAA", "41414141", "65 65", "65,65", "0x41, 0x41", "1000001 1000001", "101 101", "QUFBQUFB"} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("the output contains %q", leak)
		}
	}
	if !strings.Contains(out.String(), redacted) {
		t.Error("the output does not show that something was redacted")
	}
}

func TestIDText(t *testing.T) {
	var id ID
	if err := id.UnmarshalText([]byte("0123456789ABCDEF")); err != nil {
		t.Fatal(err)
	}
	if text, err := id.MarshalText(); err != nil || string(text) != "0123456789abcdef" {
		t.Errorf("got %s, %v", text, err)
	}
	for _, s := range []string{"", "0123456789abcde", "0123456789abcd", "0123456789abcdef00", "0123456789abcdeg"} {
		if err := id.UnmarshalText([]byte(s)); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}
