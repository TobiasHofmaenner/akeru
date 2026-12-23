// akeru runs one instance of the key service on a node.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

// version is set when a release is built.
var version = "dev"

const usage = `akeru runs one instance of the Akeru key service on a node.

Usage:
  akeru serve --dir DIR   run the instance of this node until SIGTERM or an interrupt
  akeru version           print the version

DIR contains cluster.json, ca.crt, tls.crt and tls.key. Keys are created, delivered and withdrawn with akeructl.
Exit codes: 0 done, 1 error, 2 wrong usage.
`

const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// logEnd is how long the program waits at its end for the log to be written.
const logEnd = 2 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "version":
		if len(args) > 1 {
			break
		}
		fmt.Fprintln(stdout, version)
		return exitOK
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	fmt.Fprintf(stderr, "akeru: unknown command or argument: %q\n\n%s", args, usage)
	return exitUsage
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("akeru serve", flag.ContinueOnError)
	flags.SetOutput(stderr)
	dir := flags.String("dir", "", "`directory` with cluster.json, ca.crt, tls.crt and tls.key (required)")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return exitOK
	} else if err != nil {
		return exitUsage
	}
	if *dir == "" || flags.NArg() > 0 {
		fmt.Fprintln(stderr, "akeru serve needs --dir and takes no other arguments")
		flags.Usage()
		return exitUsage
	}

	// Losing the log is bad, but losing the key is worse. So a closed pipe must not end the program, and a full one must not
	// stop it.
	signal.Ignore(syscall.SIGPIPE)
	queue := newLogQueue(stdout)
	defer queue.end(logEnd)
	log := slog.New(slog.NewJSONHandler(queue, nil))
	slog.SetDefault(log) // for net/http
	if err := masterkey.ProtectProcess(); err != nil {
		log.Warn("the memory of the process is not fully protected", "error", err)
	}
	local, err := config.LocalAddresses()
	if err == nil {
		err = serve(ctx, *dir, local, log, queue.dropped.Load)
	}
	if err != nil {
		log.Error("the instance ends", "error", err)
		return exitError
	}
	return exitOK
}
