package masterkey

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// maxInput leaves room for white space around the text form, and stops reading if something else was piped in.
const maxInput = 1024

// Read reads a master key in a form that Parse accepts from a stream until its end. If in is a terminal, it writes a prompt to
// prompt and reads one line without echo. If ctx ends first, Read restores the terminal and returns.
func Read(ctx context.Context, in io.Reader, prompt io.Writer) (Key, error) {
	read := func() ([]byte, error) { return readStream(in) }
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fd := int(f.Fd())
		before, err := term.GetState(fd)
		if err != nil {
			return Key{}, fmt.Errorf("read the terminal settings: %w", err)
		}
		defer func() { _ = term.Restore(fd, before) }()
		fmt.Fprint(prompt, "Master key: ")
		defer fmt.Fprintln(prompt)
		read = func() ([]byte, error) { return term.ReadPassword(fd) }
	}

	// A blocked read cannot be interrupted. It is left behind when ctx ends, because the program ends then too.
	type result struct {
		text []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		text, err := read()
		done <- result{text, err}
	}()
	select {
	case <-ctx.Done():
		return Key{}, fmt.Errorf("read the master key: %w", ctx.Err())
	case r := <-done:
		if r.err != nil {
			Wipe(r.text)
			return Key{}, fmt.Errorf("read the master key: %w", r.err)
		}
		return Parse(r.text)
	}
}

// readStream uses one buffer of fixed size, because a growing buffer would leave copies of the key behind.
func readStream(in io.Reader) ([]byte, error) {
	buf := make([]byte, maxInput+1)
	n, err := io.ReadFull(in, buf)
	switch {
	case err == nil:
		Wipe(buf)
		return nil, fmt.Errorf("the input is longer than %d bytes", maxInput)
	case errors.Is(err, io.EOF):
		return nil, errors.New("the input is empty")
	case errors.Is(err, io.ErrUnexpectedEOF):
		return buf[:n], nil
	default:
		Wipe(buf)
		return nil, err
	}
}
