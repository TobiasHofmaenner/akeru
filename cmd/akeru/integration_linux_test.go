package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/siderolabs/kms-client/api/kms"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/resolver"
	"google.golang.org/grpc/resolver/manual"

	"github.com/TobiasHofmaenner/akeru/internal/config"
	"github.com/TobiasHofmaenner/akeru/internal/control"
	"github.com/TobiasHofmaenner/akeru/internal/limit"
	"github.com/TobiasHofmaenner/akeru/internal/observe"
	"github.com/TobiasHofmaenner/akeru/internal/pki"
	"github.com/TobiasHofmaenner/akeru/internal/replicate"
	"github.com/TobiasHofmaenner/akeru/internal/state"
)

// These tests run several instances on loopback addresses, with the function that the program runs, and control them with
// the real akeructl. Only on Linux does every address in 127.0.0.0/8 work without preparation.

// The paths of the programs.
var akeru, akeructl string

func TestMain(m *testing.M) {
	os.Exit(testMain(m))
}

func testMain(m *testing.M) int {
	dir, err := os.MkdirTemp("", "akeru-test-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	akeru, akeructl = filepath.Join(dir, "akeru"), filepath.Join(dir, "akeructl")
	args := []string{"build", "-o", dir}
	info, _ := debug.ReadBuildInfo()
	for _, s := range info.Settings {
		if s.Key == "-race" && s.Value == "true" {
			args = append(args, "-race")
		}
	}
	if out, err := exec.Command("go", append(args, ".", "../akeructl")...).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build the programs: %v\n%s", err, out)
		return 1
	}
	return m.Run()
}

// process is a running akeructl.
type process struct {
	t      *testing.T
	cmd    *exec.Cmd
	out    output
	exited chan struct{}
}

func start(t *testing.T, stdin string, args ...string) *process {
	t.Helper()
	p := &process{t: t, cmd: exec.Command(akeructl, args...), exited: make(chan struct{})}
	p.cmd.Stdin = strings.NewReader(stdin)
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = p.cmd.Wait() // the exit code is what counts
		close(p.exited)
	}()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		<-p.exited
	})
	return p
}

// wants waits for the end and compares the exit code and parts of the output.
func (p *process) wants(code int, texts ...string) string {
	p.t.Helper()
	select {
	case <-p.exited:
	case <-time.After(30 * time.Second):
		p.t.Fatalf("%v does not end:\n%s", p.cmd.Args[1:], &p.out)
	}
	out := p.out.String()
	if got := p.cmd.ProcessState.ExitCode(); got != code {
		p.t.Fatalf("%v: exit code %d, want %d:\n%s", p.cmd.Args[1:], got, code, out)
	}
	for _, text := range texts {
		if !strings.Contains(out, text) {
			p.t.Errorf("%v: %q is missing in the output:\n%s", p.cmd.Args[1:], text, out)
		}
	}
	return out
}

func (p *process) running() bool {
	select {
	case <-p.exited:
		return false
	default:
		return true
	}
}

// prints waits until a text appears in the output.
func (p *process) prints(text string) {
	p.t.Helper()
	eventually(p.t, "akeructl prints "+text, func() bool {
		if !p.running() && !strings.Contains(p.out.String(), text) {
			p.t.Fatalf("%v ended without %q:\n%s", p.cmd.Args[1:], text, &p.out)
		}
		return strings.Contains(p.out.String(), text)
	})
}

// networks gives every test its own loopback addresses: 127.0.N.0/24.
var networks atomic.Uint32

// cluster is a directory that akeructl init has created, with three nodes and one rescue address.
type cluster struct {
	t         *testing.T
	dir       string
	cfg       *config.Config
	key       string // text form
	admin     control.Client
	instances [3]*instance
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	t.Parallel()
	c := &cluster{t: t, dir: filepath.Join(t.TempDir(), "akeru")}

	out := start(t, "", "key", "generate").wants(0, "key ID: ")
	keyID := ""
	for line := range strings.Lines(out) {
		if id, ok := strings.CutPrefix(line, "key ID: "); ok {
			keyID = strings.TrimSpace(id)
		} else if strings.HasPrefix(line, "AKERU-KEY-1-") {
			c.key = line
		}
	}
	start(t, "", "init", "--dir", c.dir, "--key-id", keyID, "--server-name", "keys.example.onion").wants(0)

	prefix := fmt.Sprintf("127.0.%d.", networks.Add(1))
	c.editConfig(func(cfg map[string]any) {
		cfg["ports"] = freePorts(prefix + "1")
		cfg["rescueAddresses"] = []string{prefix + "50"}
		nodes := []any{}
		for i := range 3 {
			addresses := []string{fmt.Sprintf("%s%d", prefix, i+1)}
			if i == 0 {
				addresses = append(addresses, "127.0.0.1") // the source of all connections that do not choose another one
			}
			nodes = append(nodes, map[string]any{
				"name": fmt.Sprintf("node-%d", i+1), "uuid": fmt.Sprintf("8f1c6d6e-0000-4000-8000-%012d", i+1), "addresses": addresses,
			})
		}
		cfg["nodes"] = nodes
	})
	c.admin = control.NewClient(pki.ControlClient(must(pki.Open(c.dir, config.ClientCert, config.ClientKey, c.cfg.ServerName, time.Now))))
	for i := range c.instances {
		c.instances[i] = &instance{t: t, cfg: c.cfg, node: c.cfg.Nodes[i], dir: c.instanceDir(t)}
	}
	return c
}

func freePorts(address string) map[string]int {
	ports := map[string]int{}
	for _, name := range []string{"kms", "control", "metrics"} {
		l := must(net.Listen("tcp", address+":0"))
		defer l.Close()
		ports[name] = l.Addr().(*net.TCPAddr).Port
	}
	return ports
}

// editConfig changes cluster.json like an operator.
func (c *cluster) editConfig(change func(map[string]any)) {
	c.t.Helper()
	name := filepath.Join(c.dir, config.ClusterFile)
	content := map[string]any{}
	if err := json.Unmarshal(must(os.ReadFile(name)), &content); err != nil {
		c.t.Fatal(err)
	}
	change(content)
	write(c.t, name, must(json.Marshal(content)))
	c.cfg = must(config.Load(c.dir))
}

// instanceDir returns a directory with only the files that belong in the cluster.
func (c *cluster) instanceDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{config.ClusterFile, config.CACert, config.PeerCert, config.PeerKey} {
		write(t, filepath.Join(dir, name), must(os.ReadFile(filepath.Join(c.dir, name))))
	}
	return dir
}

func (c *cluster) akeructl(command ...string) *process {
	c.t.Helper()
	return start(c.t, c.key, append(command, "--dir", c.dir)...)
}

func (c *cluster) startAll() {
	c.t.Helper()
	for _, i := range c.instances {
		i.start()
	}
	c.waitFor(state.Empty, c.instances[:]...)
}

func (c *cluster) unlockAll() {
	c.t.Helper()
	c.akeructl("unlock").wants(0, "node-1: confirmed, Holding", "node-2: confirmed, Holding", "node-3: confirmed, Holding")
}

func (c *cluster) state(i *instance) state.State {
	status, err := c.admin.Status(c.t.Context(), c.cfg.ControlAddress(i.node))
	if err != nil {
		return "unreachable"
	}
	return status.State
}

func (c *cluster) waitFor(want state.State, instances ...*instance) {
	c.t.Helper()
	for _, i := range instances {
		eventually(c.t, fmt.Sprintf("%s is %s", i.node.Name, want), func() bool { return c.state(i) == want })
	}
}

// instance runs the function serve like the program does.
type instance struct {
	t    *testing.T
	cfg  *config.Config
	node config.Node
	dir  string
	log  output
	stop func()
}

func (i *instance) start() {
	i.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		// The address is given here, because every instance would find all loopback addresses to be its own.
		done <- serve(ctx, i.dir, i.node.Addresses[:1], slog.New(slog.NewJSONHandler(&i.log, nil)), nothingDropped)
	}()
	i.stop = sync.OnceFunc(func() {
		cancel()
		if err := <-done; err != nil {
			i.t.Errorf("%s: %v", i.node.Name, err)
		}
	})
	i.t.Cleanup(i.stop)
	eventually(i.t, i.node.Name+" listens", func() bool {
		select {
		case err := <-done:
			i.t.Fatalf("%s ended: %v", i.node.Name, err)
		default:
		}
		return i.reachable(i.cfg.Ports.Metrics)
	})
}

func (i *instance) reachable(port uint16) bool {
	return reachable(i.node.Addresses[0], port)
}

func reachable(address netip.Addr, port uint16) bool {
	conn, err := net.Dial("tcp", netip.AddrPortFrom(address, port).String())
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func (i *instance) get(t *testing.T, path string) (int, string) {
	t.Helper()
	resp, err := http.Get(fmt.Sprintf("http://%s%s", netip.AddrPortFrom(i.node.Addresses[0], i.cfg.Ports.Metrics), path))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode, string(must(io.ReadAll(resp.Body)))
}

// node asks like Talos: one name with all addresses, a connection from the address of the node, one attempt.
type node struct {
	config.Node
	c *cluster
}

var passphrase = bytes.Repeat([]byte("p"), 32)

func (n node) client() (kms.KMSServiceClient, func()) {
	r := manual.NewBuilderWithScheme("talos")
	var addresses []resolver.Address
	for _, other := range n.c.cfg.Nodes {
		addresses = append(addresses, resolver.Address{Addr: netip.AddrPortFrom(other.Addresses[0], n.c.cfg.Ports.KMS).String()})
	}
	addresses = append(addresses, resolver.Address{Addr: n.c.rescueAddress().String()})
	r.InitialState(resolver.State{Addresses: addresses})

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(must(os.ReadFile(filepath.Join(n.c.dir, config.CACert))))
	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(n.Addresses[0], 0))}
	conn := must(grpc.NewClient("talos:///"+n.c.cfg.ServerName, grpc.WithResolvers(r),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: n.c.cfg.ServerName})),
		grpc.WithContextDialer(func(ctx context.Context, a string) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", a) }),
	))
	return kms.NewKMSServiceClient(conn), func() { conn.Close() }
}

func (n node) seal() ([]byte, error) {
	client, done := n.client()
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := client.Seal(ctx, &kms.Request{NodeUuid: n.UUID.String(), Data: passphrase})
	return resp.GetData(), err
}

func (n node) unseal(blob []byte) error {
	client, done := n.client()
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := client.Unseal(ctx, &kms.Request{NodeUuid: n.UUID.String(), Data: blob})
	if err == nil && !bytes.Equal(resp.Data, passphrase) {
		return fmt.Errorf("got another passphrase")
	}
	return err
}

func (c *cluster) node(i int) node { return node{c.cfg.Nodes[i], c} }

func (c *cluster) rescueAddress() netip.AddrPort {
	return netip.AddrPortFrom(c.cfg.RescueAddresses[0], c.cfg.Ports.KMS)
}

func (c *cluster) rescuePortOpen() bool {
	return reachable(c.rescueAddress().Addr(), c.rescueAddress().Port())
}

// The life of a cluster without an accident: unlock, restarts one after the other, lock, unlock.
func TestLifecycle(t *testing.T) {
	c := newCluster(t)
	c.startAll()
	for _, i := range c.instances {
		if code, body := i.get(t, "/readyz"); code != http.StatusServiceUnavailable || body != "Empty\n" {
			t.Errorf("%s: /readyz answers %d %q", i.node.Name, code, body)
		}
		if i.reachable(c.cfg.Ports.KMS) {
			t.Errorf("%s: the KMS port is open without a key", i.node.Name)
		}
	}
	c.akeructl("status").wants(3, "3 of 3 instances do not hold the key")

	c.unlockAll()
	c.akeructl("status").wants(0, "Holding")
	var blobs [3][]byte
	for i := range blobs {
		blob, err := c.node(i).seal()
		if err != nil {
			t.Fatalf("node %d: %v", i, err)
		}
		blobs[i] = blob
	}
	if err := c.node(0).unseal(blobs[1]); err == nil {
		t.Error("a node opened the volume of another one")
	}

	// A rolling restart, with the rule of 8.2: the next one only when the previous one is ready.
	for i, inst := range c.instances {
		inst.stop()
		if err := c.node(i).unseal(blobs[i]); err != nil {
			t.Errorf("%s cannot unlock while its instance is down: %v", inst.node.Name, err)
		}
		inst.start()
		eventually(t, inst.node.Name+" is ready", func() bool {
			code, _ := inst.get(t, "/readyz")
			return code == http.StatusOK
		})
		if s := c.state(inst); s != state.Holding {
			t.Errorf("%s is ready but %s", inst.node.Name, s)
		}
		if !strings.Contains(inst.log.String(), `"operation":"key-received","result":"ok"`) {
			t.Errorf("%s did not record the copy:\n%s", inst.node.Name, &inst.log)
		}
	}
	if err := c.node(0).unseal(blobs[0]); err != nil {
		t.Error(err)
	}

	c.akeructl("lock").wants(0, "node-1: confirmed, Locked", "node-2: confirmed, Locked", "node-3: confirmed, Locked")
	for _, i := range c.instances {
		if i.reachable(c.cfg.Ports.KMS) {
			t.Errorf("%s: the KMS port is open after a confirmed lock", i.node.Name)
		}
	}
	if err := c.node(0).unseal(blobs[0]); err == nil {
		t.Error("a node unlocked after the lock")
	}
	c.instances[1].stop()
	c.instances[1].start()
	c.waitFor(state.Locked, c.instances[1]) // and not Empty: it learned the lock again

	c.unlockAll()
	if err := c.node(2).unseal(blobs[2]); err != nil {
		t.Error(err)
	}
	if code, body := c.instances[0].get(t, "/metrics"); code != http.StatusOK || !strings.Contains(body, `akeru_state{state="Holding"} 1`) {
		t.Errorf("/metrics answers %d:\n%s", code, body)
	}
}

func TestLockSpreads(t *testing.T) {
	c := newCluster(t)
	c.startAll()
	c.unlockAll()
	begin := time.Now()
	if _, err := c.admin.Lock(t.Context(), c.cfg.ControlAddress(c.instances[0].node)); err != nil {
		t.Fatal(err)
	}
	c.waitFor(state.Locked, c.instances[:]...)
	if d := time.Since(begin); d > 8*time.Second { // 7 s by design, and time for the test itself
		t.Errorf("the lock needed %s", d)
	}
	if want := `"operation":"lock","result":"ok","node":"node-1"`; !strings.Contains(c.instances[2].log.String(), want) {
		t.Errorf("the lock from the peer is missing in the audit log:\n%s", &c.instances[2].log)
	}
}

func TestLockDuringUnlock(t *testing.T) {
	c := newCluster(t)
	c.instances[0].start()
	c.instances[1].start()
	unlock := c.akeructl("unlock", "--wait", "5m")
	unlock.prints("node-1: confirmed, Holding")
	unlock.prints("node-2: confirmed, Holding")
	unlock.prints("node-3: not confirmed")

	c.akeructl("lock").wants(3, "1 of 3 instances did not confirm")
	unlock.wants(1, "stopped, because node-", "knows a newer decision: lock 20")
	c.instances[2].start()
	c.waitFor(state.Locked, c.instances[:]...)
}

func TestLockWaitsForMissingInstance(t *testing.T) {
	c := newCluster(t)
	c.startAll()
	c.unlockAll()
	c.instances[2].stop()
	lock := c.akeructl("lock", "--wait", "5m")
	lock.prints("node-1: confirmed, Locked")
	lock.prints("node-2: confirmed, Locked")
	lock.prints("node-3: not confirmed")
	if !lock.running() {
		t.Fatal("akeructl lock --wait did not wait")
	}
	c.instances[2].start()
	lock.wants(0, "node-3: confirmed, Locked")
	c.waitFor(state.Locked, c.instances[:]...)
}

// All nodes lost their power. The rescue answers the first ones and fills the instances as they appear.
func TestRescue(t *testing.T) {
	c := newCluster(t)
	rescue := c.akeructl("rescue")
	rescue.prints("node-3: waiting")
	eventually(t, "the rescue answers", c.rescuePortOpen)

	blob, err := c.node(0).seal()
	if err != nil {
		t.Fatal(err)
	}
	rescue.prints("node-1: sealed")
	if err := c.node(0).unseal(blob); err != nil {
		t.Fatal(err)
	}
	rescue.prints("node-1: released")
	stranger := node{config.Node{UUID: c.cfg.Nodes[0].UUID, Addresses: []netip.Addr{netip.MustParseAddr("127.9.9.9")}}, c}
	if err := stranger.unseal(blob); err == nil {
		t.Error("the rescue answered an address that is not listed")
	}
	rescue.prints("127.9.9.9: connection refused, the address is not in cluster.json")

	c.instances[0].start()
	rescue.prints("node-1: instance holds the key")
	c.waitFor(state.Holding, c.instances[0])
	c.instances[1].start()
	c.waitFor(state.Holding, c.instances[1])
	c.instances[2].start()
	rescue.wants(0, "node-2: instance holds the key", "node-3: instance holds the key")
	if c.rescuePortOpen() {
		t.Error("the KMS port is open after the rescue")
	}
	if err := c.node(0).unseal(blob); err != nil {
		t.Errorf("an instance cannot open what the rescue has sealed: %v", err)
	}
}

func TestLockDuringRescue(t *testing.T) {
	c := newCluster(t)
	rescue := c.akeructl("rescue")
	rescue.prints("node-1: waiting")
	c.instances[0].start()
	c.instances[1].start()
	rescue.prints("node-1: instance holds the key")
	rescue.prints("node-2: instance holds the key")

	c.akeructl("lock").wants(3)
	rescue.wants(1, "stopped, because the key was withdrawn")
	if c.rescuePortOpen() {
		t.Error("the KMS port is open after the lock")
	}
	c.akeructl("rescue").wants(1, "is locked, lock 20", "use akeructl unlock")
	c.instances[2].start()
	c.waitFor(state.Locked, c.instances[:]...)
}

// separated is an instance without a KMS port and with a clock of its own, which has no connection to the others at first.
type separated struct {
	machine *state.Machine
	connect func()
}

func newSeparated(c *cluster, i *instance, clockError time.Duration) separated {
	c.t.Helper()
	now := func() time.Time { return time.Now().Add(clockError) }
	store := must(pki.Open(i.dir, config.PeerCert, config.PeerKey, c.cfg.ServerName, time.Now))
	machine := state.New(c.cfg.KeyID, now, c.cfg.UUIDs()...)
	observer := observe.New(slog.New(slog.NewJSONHandler(&i.log, nil)), now, "", "", observe.Sources{Snapshot: machine.Snapshot})
	replicator := replicate.New(machine, c.cfg, i.node, control.NewClient(pki.ControlClient(store)), observer)
	authorizer := pki.NewAuthorizer(store, c.cfg.Clients)
	return separated{machine, func() {
		ctx, cancel := context.WithCancel(context.Background())
		listener := must(listen(i.node, c.cfg.Ports.Control))
		var wg sync.WaitGroup
		wg.Go(func() {
			handler := control.NewHandler(machine, c.cfg, "", authorizer.Identify, observer)
			if err := control.Serve(ctx, listener, pki.ControlServer(store, authorizer), handler); err != nil {
				c.t.Error(err)
			}
		})
		wg.Go(func() { replicator.Run(ctx) })
		c.t.Cleanup(func() { cancel(); wg.Wait() })
	}}
}

// The key was withdrawn before the loss of power, but the rescue cannot see that when it starts. The lock still wins as soon
// as its instance is back. Only unlock may remove a lock.
func TestRescueFindsLockLater(t *testing.T) {
	c := newCluster(t)
	third := newSeparated(c, c.instances[2], 0)
	third.machine.Lock()
	rescue := c.akeructl("rescue")
	rescue.prints("node-3: waiting")
	c.instances[0].start()
	rescue.prints("node-1: instance holds the key")

	third.connect()
	rescue.wants(1, "stopped, because the key was withdrawn: node-") // node-1 can learn of the lock before the rescue does
	c.waitFor(state.Locked, c.instances[0], c.instances[2])
	if c.rescuePortOpen() {
		t.Error("the KMS port is open after the lock")
	}
}

// A lock during the rescue also wins if the clock of the instance that takes it is behind that of the operator.
func TestLockDuringRescueWithWrongClock(t *testing.T) {
	c := newCluster(t)
	rescue := c.akeructl("rescue")
	rescue.prints("node-1: waiting")
	c.instances[0].start()
	rescue.prints("node-1: instance holds the key")
	c.instances[0].stop() // and only the instance with the wrong clock takes the lock
	third := newSeparated(c, c.instances[2], -time.Minute)
	third.connect()
	rescue.prints("node-3: instance holds the key")

	c.akeructl("lock").wants(3, "node-3: confirmed, Locked")
	rescue.wants(1, "stopped, because the key was withdrawn: node-3 reports lock")
	if c.rescuePortOpen() {
		t.Error("the KMS port is open after the lock")
	}
	c.instances[0].start()
	c.waitFor(state.Locked, c.instances[0], c.instances[2])
}

// The nodes get their passphrases, but the instances get no key. The operator has to see why.
func TestRescueShowsProblemsOfInstances(t *testing.T) {
	c := newCluster(t)
	old := authority(t, time.Now().Add(-400*24*time.Hour), pki.KindPeer) // longer than a certificate is valid
	both := append(must(os.ReadFile(filepath.Join(c.dir, config.CACert))), old[config.CACert]...)
	write(t, filepath.Join(c.dir, config.CACert), both)
	expired := c.instances[1]
	expired.dir = c.instanceDir(t)
	write(t, filepath.Join(expired.dir, config.PeerCert), old[config.PeerCert])
	write(t, filepath.Join(expired.dir, config.PeerKey), old[config.PeerKey])
	c.instances[0].start()
	expired.start()

	rescue := c.akeructl("rescue")
	rescue.prints("node-1: instance holds the key")
	rescue.prints("node-2: instance: ")
	rescue.prints("certificate has expired")
	rescue.prints("node-3: waiting")
	_ = rescue.cmd.Process.Signal(syscall.SIGINT)
	rescue.wants(3)

	// The admin certificate has expired, and the new one is not in the cluster.json of any instance.
	for _, name := range []string{config.ClientCert, config.ClientKey} {
		if err := os.Remove(filepath.Join(c.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	start(t, "", "cert", "issue", "admin", "--name", "operator-2", "--dir", c.dir).wants(0)
	rescue = c.akeructl("rescue")
	eventually(t, "the rescue answers", c.rescuePortOpen)
	rescue.prints("node-1: instance: ")
	rescue.prints("(does the cluster.json of the instance contain this client certificate?)")
}

func TestInterruptedRescue(t *testing.T) {
	c := newCluster(t)
	c.instances[0].start()
	rescue := c.akeructl("rescue")
	rescue.prints("node-1: instance holds the key")
	if err := rescue.cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	rescue.wants(3, "interrupted, 1 of 3 instances hold the key")
}

// An instance with a certificate that is not that of a peer never gets the key, neither from akeructl nor from a holder.
func TestInstanceWithWrongCertificate(t *testing.T) {
	past := time.Now().Add(-400 * 24 * time.Hour) // longer than a certificate is valid
	tests := []struct {
		name  string
		files func(c *cluster, dir string)
		want  string
	}{
		{"another authority", func(c *cluster, dir string) {
			other := authority(c.t, time.Now(), pki.KindPeer)
			for _, name := range []string{config.CACert, config.PeerCert, config.PeerKey} {
				write(c.t, filepath.Join(dir, name), other[name])
			}
		}, "unknown authority"},
		{"expired", func(c *cluster, dir string) {
			// The healthy instances trust both authorities, so only the expiry is wrong.
			old := authority(c.t, past, pki.KindPeer)
			both := append(must(os.ReadFile(filepath.Join(c.dir, config.CACert))), old[config.CACert]...)
			for _, d := range []string{c.dir, dir, c.instances[0].dir, c.instances[1].dir} {
				write(c.t, filepath.Join(d, config.CACert), both)
			}
			write(c.t, filepath.Join(dir, config.PeerCert), old[config.PeerCert])
			write(c.t, filepath.Join(dir, config.PeerKey), old[config.PeerKey])
		}, "expired"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newCluster(t)
			bad := c.instances[2]
			tt.files(c, bad.dir)
			for _, i := range c.instances {
				i.start()
			}
			c.akeructl("unlock").wants(3, "node-1: confirmed, Holding", "node-2: confirmed, Holding", "node-3: not confirmed", tt.want)

			// Two holders are there. The bad instance has polled when its peers have refused it, or it has refused them.
			eventually(t, "a poll", func() bool {
				_, body := bad.get(t, "/metrics")
				return strings.Contains(body, `akeru_peers{state="unreachable"} 2`)
			})
			if code, body := bad.get(t, "/readyz"); code != http.StatusServiceUnavailable || body != "Empty\n" {
				t.Errorf("/readyz answers %d %q", code, body)
			}
			if bad.reachable(c.cfg.Ports.KMS) {
				t.Error("the KMS port is open")
			}

			// With the right files it gets the key without an operator.
			bad.stop()
			bad.dir = c.instanceDir(t)
			bad.start()
			c.waitFor(state.Holding, bad)
		})
	}
}

// An instance does not even start with a certificate that all others would refuse, and does not take one over later. The
// mistake is then visible in its log, and not only when nodes wait.
func TestRescueCertificateAsPeer(t *testing.T) {
	c := newCluster(t)
	i := c.instances[0]
	replace := func(cert, key string) {
		write(t, filepath.Join(i.dir, config.PeerCert), must(os.ReadFile(filepath.Join(c.dir, cert))))
		write(t, filepath.Join(i.dir, config.PeerKey), must(os.ReadFile(filepath.Join(c.dir, key))))
	}
	replace(config.RescueCert, config.RescueKey)
	err := serve(t.Context(), i.dir, i.node.Addresses[:1], slog.New(slog.DiscardHandler), nothingDropped)
	if err == nil || !strings.Contains(err.Error(), "not that of a peer") {
		t.Errorf("got %v", err)
	}
	replace(config.PeerCert, config.PeerKey)
	i.start()
}

// authority returns the files of an authority that was created at another time.
func authority(t *testing.T, now time.Time, kind pki.Kind) map[string][]byte {
	t.Helper()
	caCert, caKey, err := pki.NewCA("keys.example.onion", now)
	if err != nil {
		t.Fatal(err)
	}
	cert, key, err := pki.Issue(caCert, caKey, kind, "keys.example.onion", now)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{config.CACert: caCert, config.PeerCert: cert, config.PeerKey: key}
}

func TestClientCertificates(t *testing.T) {
	c := newCluster(t)
	alarm, unlisted := filepath.Join(t.TempDir(), "alarm"), filepath.Join(t.TempDir(), "unlisted")
	entry := start(t, "", "cert", "issue", "alarm", "--name", "intrusion-detection", "--dir", alarm).wants(0)
	start(t, "", "cert", "issue", "admin", "--name", "stranger", "--dir", unlisted).wants(0)
	c.editConfig(func(cfg map[string]any) {
		client := map[string]any{}
		if err := json.Unmarshal([]byte(entry[strings.Index(entry, "{"):]), &client); err != nil {
			t.Fatal(err)
		}
		cfg["clients"] = append(cfg["clients"].([]any), client)
	})
	for _, dir := range []string{alarm, unlisted} {
		write(t, filepath.Join(dir, config.ClusterFile), must(os.ReadFile(filepath.Join(c.dir, config.ClusterFile))))
		write(t, filepath.Join(dir, config.CACert), must(os.ReadFile(filepath.Join(c.dir, config.CACert))))
	}
	for _, i := range c.instances {
		i.dir = c.instanceDir(t)
	}
	c.startAll()

	start(t, c.key, "unlock", "--dir", alarm).wants(3, "refuses this certificate or address")
	start(t, c.key, "unlock", "--dir", unlisted).wants(3, "contain this client certificate?")
	start(t, "", "lock", "--dir", unlisted).wants(3)
	c.waitFor(state.Empty, c.instances[:]...)
	c.unlockAll()
	start(t, "", "lock", "--dir", alarm).wants(0, "node-3: confirmed, Locked")
	if want := `"error":"the role alarm does not permit this"`; !strings.Contains(c.instances[0].log.String(), want) {
		t.Errorf("the refused unlock is missing in the audit log:\n%s", &c.instances[0].log)
	}
}

// One machine opens as many connections as it can. The others, and above all the health check of the node itself, must still
// get through: an instance that fails its health check is restarted and loses the key.
func TestConnectionLimits(t *testing.T) {
	c := newCluster(t)
	i := c.instances[0]
	i.start()
	open := func(source string, port uint16) (closed func() bool) {
		t.Helper()
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		conn := must(dialer.Dial("tcp", netip.AddrPortFrom(i.node.Addresses[0], port).String()))
		t.Cleanup(func() { conn.Close() })
		return func() bool {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, err := conn.Read(make([]byte, 1))
			timeout, ok := errors.AsType[net.Error](err)
			return !ok || !timeout.Timeout()
		}
	}
	self := i.node.Addresses[0].String()
	for name, port := range map[string]uint16{"metrics": c.cfg.Ports.Metrics, "control": c.cfg.Ports.Control} {
		for range limit.PerSource {
			open("127.9.9.9", port)
		}
		if !open("127.9.9.9", port)() {
			t.Errorf("%s: a connection above the limit was accepted", name)
		}
		if open("127.9.9.8", port)() {
			t.Errorf("%s: another address is refused too", name)
		}
	}
	for range limit.PerSource {
		open(self, c.cfg.Ports.Metrics)
	}
	if open(self, c.cfg.Ports.Metrics)() {
		t.Error("the node itself is refused")
	}
	if _, body := i.get(t, "/metrics"); !strings.Contains(body, `akeru_rejected_connections_total{reason="limit"} 2`) {
		t.Errorf("the refusals are not counted:\n%s", body)
	}
	i.stop()
	for _, want := range []string{`"source":"127.9.9.9","fingerprint":"","pair":{"epoch":0,"locked":false},"reason":"limit","error":"on the `, `"omitted":1`} {
		if strings.Count(i.log.String(), want) != 1 {
			t.Errorf("%s is not exactly once in the audit log:\n%s", want, &i.log)
		}
	}
}

// The real program, whose log goes to a pipe that nobody reads any more. It must keep the key.
func TestLogReaderIsGone(t *testing.T) {
	c := newCluster(t)
	i := c.instances[0]
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	cmd := exec.Command(akeru, "serve", "--dir", i.dir) // is node-1, because 127.0.0.1 belongs to every machine
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	eventually(t, "the program listens", func() bool { return i.reachable(c.cfg.Ports.Metrics) })
	c.akeructl("unlock").wants(3, "node-1: confirmed, Holding")
	eventually(t, "the lost lines are counted", func() bool {
		_, body := i.get(t, "/metrics")
		return strings.Contains(body, "akeru_log_lines_dropped_total ") && !strings.Contains(body, "akeru_log_lines_dropped_total 0\n")
	})
	if s := c.state(i); s != state.Holding {
		t.Errorf("the state is %s", s)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("the program ended with %v", err)
	}
}

func TestCheck(t *testing.T) {
	c := newCluster(t)
	c.akeructl("check", "--key").wants(1, "ok    the master key has the key ID", "ok    ca.crt is valid until", "ok    client.crt is valid until",
		"ok    rescue.crt is valid until", "ok    this machine has a rescue address", "FAIL  node-1 answers on", "3 checks failed")
	c.startAll()
	c.akeructl("check").wants(0, "node-1 answers on", "Empty", "node-3 uses a certificate that is valid until")
	wrongKey := start(t, "", "key", "generate").wants(0)
	wrongKey = wrongKey[strings.Index(wrongKey, "AKERU-KEY"):]
	wrongKey, _, _ = strings.Cut(wrongKey, "\n")
	start(t, wrongKey, "check", "--key", "--dir", c.dir).wants(1, "FAIL  the master key has the key ID", "wrong master key", "1 checks failed")
	start(t, wrongKey, "unlock", "--dir", c.dir).wants(1, "wrong master key")
	start(t, wrongKey, "rescue", "--dir", c.dir).wants(1, "wrong master key")
	c.waitFor(state.Empty, c.instances[:]...)

	// The operator has changed cluster.json, and the instances still use the old one.
	c.editConfig(func(cfg map[string]any) { cfg["rescueAddresses"] = []string{"192.0.2.50"} })
	c.akeructl("check").wants(1, "FAIL  node-1 answers on", "uses another cluster.json", "192.0.2.50 is not assigned to this machine", "4 checks failed")
	c.akeructl("status").wants(3, "node-2: the instance uses another cluster.json")
	c.akeructl("rescue").wants(1, "192.0.2.50 is not assigned to this machine")
}
