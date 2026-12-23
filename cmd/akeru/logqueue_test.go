package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestLogQueue(t *testing.T) {
	var out output
	q := newLogQueue(&out)
	buffer := make([]byte, 0, 10)
	var want strings.Builder
	for i := range 100 {
		buffer = fmt.Appendf(buffer[:0], "%d\n", i) // the caller uses its buffer again
		if n, err := q.Write(buffer); n != len(buffer) || err != nil {
			t.Fatal(n, err)
		}
		want.Write(buffer)
	}
	q.end(10 * time.Second)
	if out.String() != want.String() || q.dropped.Load() != 0 {
		t.Errorf("%d lines lost, got %q", q.dropped.Load(), out.String())
	}
}

// Nobody reads the log. Writing must not wait, or a lock would.
func TestLogQueueBlocked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := io.Pipe()
		q := newLogQueue(w)
		start := time.Now()
		for range queueLength + 1 { // one is in the hands of the goroutine
			_, _ = q.Write([]byte("line\n"))
			synctest.Wait()
		}
		if q.dropped.Load() != 0 {
			t.Errorf("%d lines lost, but there was a place for each", q.dropped.Load())
		}
		_, _ = q.Write([]byte("line\n"))
		_, _ = q.Write([]byte("line\n"))
		if q.dropped.Load() != 2 {
			t.Errorf("%d lines counted as lost, want 2", q.dropped.Load())
		}
		if d := time.Since(start); d > 0 {
			t.Errorf("writing took %s", d)
		}
		q.end(time.Second)
		if d := time.Since(start); d != time.Second {
			t.Errorf("the end took %s", d)
		}
		r.CloseWithError(errors.New("broken")) // every line fails now
		synctest.Wait()
		if want := uint64(2 + queueLength + 1); q.dropped.Load() != want {
			t.Errorf("%d lines counted as lost, want %d", q.dropped.Load(), want)
		}
		q.end(time.Second)
	})
}
