package masterkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openTerminal returns both ends of a new pseudo terminal.
func openTerminal(t *testing.T) (master, terminal *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { terminal.Close() })
	return master, terminal
}

func echo(t *testing.T, terminal *os.File) bool {
	t.Helper()
	settings, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return settings.Lflag&unix.ECHO != 0
}

func waitForNoEcho(t *testing.T, terminal *os.File) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); echo(t, terminal); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("echo was not switched off")
		}
	}
}

type readResult struct {
	key Key
	err error
}

func TestReadTerminal(t *testing.T) {
	v := vectors(t)[0]
	master, terminal := openTerminal(t)
	done := make(chan readResult, 1)
	go func() {
		k, err := Read(t.Context(), terminal, terminal)
		done <- readResult{k, err}
	}()
	waitForNoEcho(t, terminal)
	if _, err := io.WriteString(master, v.Text+"\n"); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.key.ID().String() != v.ID {
		t.Fatalf("got %v, %v", r.key.ID(), r.err)
	}
	if !echo(t, terminal) {
		t.Error("echo was not switched on again")
	}

	// Everything the operator has seen, up to a mark.
	if _, err := io.WriteString(terminal, "END"); err != nil {
		t.Fatal(err)
	}
	var screen []byte
	for buf := make([]byte, 256); !bytes.Contains(screen, []byte("END")); {
		n, err := master.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		screen = append(screen, buf[:n]...)
	}
	if got := string(screen); !strings.Contains(got, "Master key: ") || strings.Contains(got, "AKERU") {
		t.Errorf("the terminal shows %q", got)
	}
}

func TestReadTerminalInterrupted(t *testing.T) {
	master, terminal := openTerminal(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan readResult, 1)
	go func() {
		k, err := Read(ctx, terminal, io.Discard)
		done <- readResult{k, err}
	}()
	waitForNoEcho(t, terminal)
	cancel()
	if r := <-done; !errors.Is(r.err, context.Canceled) || !r.key.Empty() {
		t.Errorf("got %v", r.err)
	}
	if !echo(t, terminal) {
		t.Error("echo was not switched on again")
	}
	if _, err := io.WriteString(master, "\n"); err != nil { // ends the read that was left behind
		t.Fatal(err)
	}
}

func TestProtectProcess(t *testing.T) {
	err := ProtectProcess()
	checkProtected(t)
	// It depends on the machine whether memory may be locked.
	if err == nil && lockedMemory(t) == "0 kB" {
		t.Error("no error, but memory is not locked")
	}
	if err != nil && !strings.HasPrefix(err.Error(), "memory is not locked: the limit") {
		t.Error(err)
	}
}

const limitedHelper = "AKERU_TEST_LIMITED"

// TestProtectProcessWithLimit runs itself again, because a process cannot get its privileges back.
func TestProtectProcessWithLimit(t *testing.T) {
	if os.Getenv(limitedHelper) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestProtectProcessWithLimit$")
		cmd.Env = append(os.Environ(), limitedHelper+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v\n%s", err, out)
		}
		return
	}

	runtime.LockOSThread() // capabilities belong to a thread
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	if err := unix.Capset(&header, &make([]unix.CapUserData, 2)[0]); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: 1 << 16, Max: 1 << 16}); err != nil {
		t.Fatal(err)
	}
	err := ProtectProcess()
	if err == nil || !strings.Contains(err.Error(), "memory is not locked: the limit for locked memory is 65536 bytes") {
		t.Errorf("got error %v", err)
	}
	checkProtected(t)
	if got := lockedMemory(t); got != "0 kB" {
		t.Errorf("%s of memory are locked", got)
	}
}

func checkProtected(t *testing.T) {
	t.Helper()
	var core unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &core); err != nil || core != (unix.Rlimit{}) {
		t.Errorf("the limit for core dumps is %v, %v", core, err)
	}
	if dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || dumpable != 0 {
		t.Errorf("dumpable is %d, %v", dumpable, err)
	}
}

func lockedMemory(t *testing.T) string {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(status)) {
		if value, ok := strings.CutPrefix(line, "VmLck:"); ok {
			return strings.TrimSpace(value)
		}
	}
	t.Fatal("/proc/self/status has no VmLck")
	return ""
}
