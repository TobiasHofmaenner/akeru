package main

import (
	"bytes"
	"io"
	"sync/atomic"
	"time"
)

// queueLength is the number of lines that can wait. A line has at most a few KiB.
const queueLength = 1000

// logQueue writes the log in the background. The program writes a line for every released key and every lock, and a pipe
// that nobody reads would otherwise stop all of that. A line that finds no place is lost and counted.
type logQueue struct {
	w       io.Writer
	lines   chan []byte   // nil asks for the end
	ended   chan struct{} // closed when all lines before the nil are written
	dropped atomic.Uint64
}

func newLogQueue(w io.Writer) *logQueue {
	q := &logQueue{w: w, lines: make(chan []byte, queueLength), ended: make(chan struct{})}
	go q.run()
	return q
}

func (q *logQueue) run() {
	defer close(q.ended)
	for line := range q.lines {
		if line == nil {
			return
		}
		if _, err := q.w.Write(line); err != nil {
			q.dropped.Add(1)
		}
	}
}

// Write takes one line. It neither waits nor fails.
func (q *logQueue) Write(line []byte) (int, error) {
	select {
	case q.lines <- bytes.Clone(line):
	default:
		q.dropped.Add(1)
	}
	return len(line), nil
}

// end waits until the lines are written, but not longer than the given time. Later lines are lost.
func (q *logQueue) end(wait time.Duration) {
	timeout := time.After(wait)
	select {
	case q.lines <- nil:
	case <-timeout:
		return
	}
	select {
	case <-q.ended:
	case <-timeout:
	}
}
