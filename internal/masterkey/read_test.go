package masterkey

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReadStream(t *testing.T) {
	v := vectors(t)[0]
	broken := errors.New("broken")
	for _, tt := range []struct {
		name string
		in   io.Reader
		want string // part of the error, empty for success
	}{
		{"key with line break", strings.NewReader(v.Text + "\n"), ""},
		{"in small pieces", iotest.OneByteReader(strings.NewReader(v.Text)), ""},
		{"largest input", strings.NewReader(v.Text + strings.Repeat("\n", maxInput-len(v.Text))), ""},
		{"empty", strings.NewReader(""), "empty"},
		{"too long", strings.NewReader(v.Text + strings.Repeat("\n", maxInput-len(v.Text)+1)), "longer"},
		{"failing", io.MultiReader(strings.NewReader(v.Text), iotest.ErrReader(broken)), "broken"},
		{"no key", strings.NewReader("hello\n"), ErrFormat.Error()},
		{"mistyped", strings.NewReader(v.Text + "A"), ErrMistyped.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var prompt strings.Builder
			k, err := Read(t.Context(), tt.in, &prompt)
			if prompt.Len() > 0 {
				t.Errorf("a prompt was written for a stream: %q", prompt.String())
			}
			if tt.want == "" {
				if err != nil || k.ID().String() != v.ID {
					t.Errorf("got %v, %v", k.ID(), err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) || !k.Empty() {
				t.Errorf("got error %v, want %q", err, tt.want)
			}
		})
	}
}

func TestReadEndsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	in, w := io.Pipe() // blocks for ever
	defer w.Close()
	if _, err := Read(ctx, in, io.Discard); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}
