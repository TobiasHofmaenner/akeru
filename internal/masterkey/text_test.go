package masterkey

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestParseIgnoresLayout(t *testing.T) {
	v := vectors(t)[0]
	want := fromHex(t, v.Key)
	for name, text := range map[string]string{
		"lower case":  strings.ToLower(v.Text),
		"no dashes":   strings.ReplaceAll(v.Text, "-", ""),
		"spaces":      strings.ReplaceAll(v.Text, "-", " "),
		"line breaks": "\r\n\t " + strings.ReplaceAll(v.Text, "-", "-\r\n") + "\n",
	} {
		k, err := Parse([]byte(text))
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if !bytes.Equal(k.Bytes(), want.Bytes()) {
			t.Errorf("%s: another key", name)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	valid := vectors(t)[0].Text
	last := len(valid) - 1
	for _, tt := range []struct {
		name, text string
		want       error
	}{
		{"empty", "", ErrFormat},
		{"raw key with a byte missing", strings.Repeat("k", Size-1), ErrFormat},
		{"raw key with a line break", strings.Repeat("k", Size) + "\n", ErrFormat},
		{"text with the length of a raw key", valid[:Size], ErrMistyped},
		{"other text", "hello", ErrFormat},
		{"other version", strings.Replace(valid, "KEY-1-", "KEY-2-", 1), ErrFormat},
		{"prefix only", textPrefix, ErrMistyped},
		{"character missing", valid[:last], ErrMistyped},
		{"character added", valid + "A", ErrMistyped},
		{"digit outside of the alphabet", valid[:last] + "1", ErrMistyped},
		{"character that is not ASCII", valid[:last-1] + "\u00e4", ErrMistyped},
		{"two characters swapped", valid[:17] + valid[18:19] + valid[17:18] + valid[19:], ErrMistyped},
	} {
		t.Run(tt.name, func(t *testing.T) {
			text := []byte(tt.text)
			if tt.text == valid {
				t.Fatal("the test case does not change the key")
			}
			k, err := Parse(text)
			if !errors.Is(err, tt.want) || !k.Empty() {
				t.Errorf("got %v, want %v", err, tt.want)
			}
			if !bytes.Equal(text, make([]byte, len(text))) {
				t.Error("the text was not overwritten")
			}
		})
	}
}

// If an instance holds the last copy, the operator saves the 32 bytes that it hands out to its peers.
func TestParseRawKey(t *testing.T) {
	want := bytes.Repeat([]byte("\n -\x00"), Size/4) // nothing in it is layout
	text := bytes.Clone(want)
	k, err := Parse(text)
	if err != nil || !bytes.Equal(k.Bytes(), want) {
		t.Errorf("got another key, %v", err)
	}
	if !bytes.Equal(text, make([]byte, Size)) {
		t.Error("the input was not overwritten")
	}
	if k, err := Parse(make([]byte, Size)); err == nil || !k.Empty() {
		t.Error("accepted a key of zeros")
	}
}

// Every single wrong character has to be found, including one that only changes the two unused bits at the end.
func TestParseFindsEveryWrongCharacter(t *testing.T) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	valid := vectors(t)[0].Text
	for i := len(textPrefix); i < len(valid); i++ {
		if valid[i] == '-' {
			continue
		}
		for _, c := range []byte(alphabet) {
			if c == valid[i] {
				continue
			}
			text := []byte(valid)
			text[i] = c
			if _, err := Parse(text); !errors.Is(err, ErrMistyped) {
				t.Errorf("%c at position %d: got %v", c, i, err)
			}
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, v := range vectors(f) {
		f.Add([]byte(v.Text))
		f.Add([]byte(strings.ToLower(v.Text)))
	}
	f.Add([]byte(textPrefix))
	f.Add(bytes.Repeat([]byte{1}, Size))
	f.Add(make([]byte, Size))
	f.Fuzz(func(t *testing.T, in []byte) {
		k, err := Parse(bytes.Clone(in))
		if err != nil {
			if zeros := bytes.Equal(in, make([]byte, Size)); !errors.Is(err, ErrFormat) && !errors.Is(err, ErrMistyped) && !zeros {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		if len(in) == Size {
			if !bytes.Equal(k.Bytes(), in) {
				t.Fatal("another key than the raw one")
			}
			return
		}
		// Apart from the layout there is only one text for a key.
		plain := strings.Map(func(r rune) rune {
			if strings.ContainsRune("- \t\n\v\f\r", r) {
				return -1
			}
			return r
		}, string(in))
		if got := strings.ReplaceAll(string(k.Text()), "-", ""); got != strings.ToUpper(plain) {
			t.Fatalf("%q was accepted, but its text form is %q", in, got)
		}
	})
}

func FuzzTextRoundTrip(f *testing.F) {
	f.Add(bytes.Repeat([]byte{1}, Size))
	f.Fuzz(func(t *testing.T, raw []byte) {
		k, err := New(bytes.Clone(raw))
		if err != nil {
			return
		}
		again, err := Parse(k.Text())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again.Bytes(), raw) {
			t.Fatal("another key came back")
		}
	})
}
