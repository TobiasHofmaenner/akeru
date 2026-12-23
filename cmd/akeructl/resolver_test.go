package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/TobiasHofmaenner/akeru/internal/config"
)

// Section 8.6 of the design: no DNS server is asked for the endpoint in the Talos documents, because it may not answer while
// the cluster starts. Without a proxy, Talos uses the DNS resolver of gRPC, and this one the default resolver of package net.
//
// This test replaces that resolver. No test that runs at the same time may resolve a name, so it is not parallel.
func TestEndpointNeedsNoDNS(t *testing.T) {
	original := net.DefaultResolver
	defer func() { net.DefaultResolver = original }()

	for name, wantQuestions := range map[string]bool{
		"keys.example.onion": false,
		"keys.example.org":   true, // shows that the test would notice a question
	} {
		dir := filepath.Join(t.TempDir(), "akeru")
		if r := akeructl(t, "init", "--dir", dir, "--key-id", "0123456789abcdef", "--server-name", name); r.code != exitOK {
			t.Fatal(r.stderr)
		}
		example := string(must(os.ReadFile("../../internal/config/testdata/cluster.json")))
		writeFile(t, filepath.Join(dir, config.ClusterFile), []byte(strings.Replace(example, "keys.example.onion", name, 1)))
		documents := akeructl(t, "talos", "config", "--dir", dir)
		endpoint := regexp.MustCompile(`endpoint: https://(\S+)`).FindStringSubmatch(documents.stdout)
		if endpoint == nil {
			t.Fatalf("no endpoint in %+v", documents)
		}

		var questions atomic.Int32
		asked := make(chan struct{}, 100)
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			questions.Add(1)
			asked <- struct{}{}
			<-ctx.Done()
			return nil, errors.New("the DNS server does not answer")
		}}
		conn := must(grpc.NewClient("dns:///"+endpoint[1], grpc.WithTransportCredentials(insecure.NewCredentials())))
		conn.Connect()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		// Without a server, the name is not in the hosts file of this machine, and gRPC reports that at once.
		failed := make(chan struct{})
		go func() {
			defer close(failed)
			for state := conn.GetState(); state != connectivity.TransientFailure; state = conn.GetState() {
				if !conn.WaitForStateChange(ctx, state) {
					return
				}
			}
		}()
		select {
		case <-failed:
		case <-asked:
		}
		if ctx.Err() != nil {
			t.Errorf("%s: gRPC has not finished", endpoint[1])
		}
		cancel()
		conn.Close()
		<-failed
		if got := questions.Load() > 0; got != wantQuestions {
			t.Errorf("%s: %d questions to DNS servers", endpoint[1], questions.Load())
		}
	}
}
