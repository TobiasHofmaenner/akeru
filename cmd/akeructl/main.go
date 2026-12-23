// akeructl creates, delivers and withdraws the master key of Akeru. It runs on an operator machine, outside the cluster.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TobiasHofmaenner/akeru/internal/masterkey"
)

// version is set when a release is built.
var version = "dev"

const usage = `akeructl %s controls the Akeru key service from outside the cluster.

Usage:
  akeructl COMMAND [ARGUMENTS]

Preparation:
  key generate   create a master key and print it
  init           create the certificate authority, the first certificates and a skeleton of cluster.json
  cert issue     issue a certificate: peer, rescue, admin or alarm
  talos config   print the Talos configuration documents
  check          would a rescue from this machine work now?

Operation:
  status         show the state of every instance
  unlock         deliver the master key to running instances, also to locked ones
  lock           withdraw the key from all instances
  rescue         answer the nodes from this machine while no instance holds the key

Which one? Nodes wait during boot and no instance answers: rescue. Instances run but are empty or locked: unlock.
The master key is read from standard input. On a terminal, akeructl asks for it.

Exit codes: 0 done, 1 error or failed check, 2 wrong usage, 3 not all instances confirmed or hold the key.
"akeructl COMMAND --help" shows the arguments of a command.
`

// The exit codes of all commands.
const (
	exitOK         = 0
	exitError      = 1
	exitUsage      = 2
	exitIncomplete = 3
)

// usageError is a mistake in the command line.
type usageError string

func (e usageError) Error() string { return string(e) }

// incompleteError means that a command worked, but not for all instances.
type incompleteError string

func (e incompleteError) Error() string { return string(e) }

// console is the outside world of a command.
type console struct {
	stdin   io.Reader
	stdout  io.Writer // results
	stderr  io.Writer // everything else, so that results can be piped
	protect func() error
}

var commands = []struct {
	name string
	run  func(context.Context, *console, []string) error
}{
	{"key generate", generateKey},
	{"init", initialize},
	{"cert issue", issueCertificate},
	{"talos config", printTalosConfig},
	{"check", check},
	{"status", showStatus},
	{"unlock", unlock},
	{"lock", lock},
	{"rescue", rescue},
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	c := &console{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, protect: masterkey.ProtectProcess}
	code := run(ctx, c, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(ctx context.Context, c *console, args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(c.stderr, usage, version)
		return exitUsage
	}
	if slices.Contains([]string{"help", "-h", "-help", "--help"}, args[0]) {
		fmt.Fprintf(c.stdout, usage, version)
		return exitOK
	}
	for _, cmd := range commands {
		words := strings.Fields(cmd.name)
		if len(args) < len(words) || !slices.Equal(args[:len(words)], words) {
			continue
		}
		return c.exitCode(cmd.name, cmd.run(ctx, c, args[len(words):]))
	}
	fmt.Fprintf(c.stderr, "akeructl: unknown command %q, see akeructl --help\n", strings.Join(args, " "))
	return exitUsage
}

// exitCode reports the error of a command.
func (c *console) exitCode(command string, err error) int {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	fmt.Fprintf(c.stderr, "akeructl %s: %v\n", command, err)
	if _, ok := errors.AsType[usageError](err); ok {
		fmt.Fprintf(c.stderr, "See akeructl %s --help\n", command)
		return exitUsage
	}
	if _, ok := errors.AsType[incompleteError](err); ok {
		return exitIncomplete
	}
	return exitError
}

// newFlags returns the flags of a command. The usage text begins with synopsis.
func newFlags(synopsis string) *flag.FlagSet {
	flags := flag.NewFlagSet("", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Usage: akeructl %s\n\n", synopsis)
		flags.PrintDefaults()
	}
	return flags
}

// parse reads the flags of a command that takes no other arguments, and prints the usage text if it is asked for.
func (c *console) parse(flags *flag.FlagSet, args []string) error {
	flags.SetOutput(io.Discard) // errors are printed by exitCode
	err := flags.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		flags.SetOutput(c.stdout)
		flags.Usage()
		return err
	case err != nil:
		return usageError(err.Error())
	case flags.NArg() > 0:
		return usageError(fmt.Sprintf("unexpected argument %q", flags.Arg(0)))
	}
	return nil
}

// parseWithDir is parse for a command that needs the directory in dir.
func (c *console) parseWithDir(flags *flag.FlagSet, args []string, dir *string) error {
	if err := c.parse(flags, args); err != nil {
		return err
	}
	if *dir == "" {
		return usageError("--dir is required")
	}
	return nil
}

// parseRepeated is parseWithDir for a command with --wait.
func (c *console) parseRepeated(flags *flag.FlagSet, args []string, dir *string, wait *time.Duration) error {
	if err := c.parseWithDir(flags, args, dir); err != nil {
		return err
	}
	if *wait < 0 {
		return usageError("--wait cannot be negative")
	}
	return nil
}

func waitFlag(flags *flag.FlagSet) *time.Duration {
	return flags.Duration("wait", 0, "repeat until all instances have confirmed, at most for this `duration`, for example 5m")
}

func dirFlag(flags *flag.FlagSet, content string) *string {
	return flags.String("dir", "", "`directory` with "+content+" (required)")
}

// protectMemory is called before a command handles a secret. It cannot do everything on every system, and the operator
// decides whether that is good enough.
func (c *console) protectMemory() {
	if err := c.protect(); err != nil {
		text := strings.ReplaceAll(err.Error(), "\n", "; ")
		fmt.Fprintf(c.stderr, "warning: the memory of this program is not fully protected: %s\n", text)
	}
}

// readKey reads the master key and refuses one that is not the key of the configuration. The caller overwrites it.
func (c *console) readKey(ctx context.Context, accepted masterkey.ID) (masterkey.Key, error) {
	c.protectMemory()
	key, err := masterkey.Read(ctx, c.stdin, c.stderr)
	if err != nil {
		return masterkey.Key{}, err
	}
	if id := key.ID(); id != accepted {
		key.Wipe()
		return masterkey.Key{}, fmt.Errorf("%w: its key ID is %s, cluster.json has %s", masterkey.ErrKeyID, id, accepted)
	}
	return key, nil
}
