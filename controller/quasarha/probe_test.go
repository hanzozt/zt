// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/storage/boltz"
	"github.com/hanzozt/zt/v2/common/pqtls"
	"github.com/stretchr/testify/require"
)

func quick(node string, probe func(context.Context) error) Config {
	return Config{
		NodeID:           node,
		LeaseTTL:         4 * time.Second,
		RenewInterval:    100 * time.Millisecond,
		AcquireInterval:  50 * time.Millisecond,
		SnapshotInterval: time.Hour,
		RPCTimeout:       time.Second,
		Probe:            probe,
		Silence:          500 * time.Millisecond,
	}
}

func holder(t *testing.T, leases LeaseStore) string {
	t.Helper()
	rec, err := leases.Get(context.Background(), DefaultLeaseKey)
	require.NoError(t, err)
	if !rec.Exists || !time.Now().Before(rec.Lease.ExpiresAt) {
		return ""
	}
	return rec.Lease.Node
}

// serve runs until told to stop, as a controller does.
func serve(ctx context.Context, _ func(boltz.Db)) error {
	<-ctx.Done()
	return nil
}

// A leader whose controller goes quiet releases the lease and another node leads.
func TestSupervisor_SilentControllerHandsOver(t *testing.T) {
	leases, snaps := newMemLeaseStore(), newMemSnapshotStore()
	ctx, cancel := context.WithCancel(context.Background())
	var quiet atomic.Bool
	a := NewSupervisorWithStores(quick("node-a", func(context.Context) error {
		if quiet.Load() {
			return errors.New("connection refused")
		}
		return nil
	}), filepath.Join(t.TempDir(), "a.db"), leases, snaps)
	a.exit = func(int) { t.Error("a controller that stopped must not end the process") }
	b := NewSupervisorWithStores(quick("node-b", func(context.Context) error { return nil }), filepath.Join(t.TempDir(), "b.db"), leases, snaps)

	done := make(chan error, 2)
	go func() { done <- a.Run(ctx, serve) }()
	require.Eventually(t, func() bool { return holder(t, leases) == "node-a" }, 5*time.Second, 10*time.Millisecond)
	go func() { done <- b.Run(ctx, serve) }()

	time.Sleep(1200 * time.Millisecond) // past Silence: an answering controller keeps the lease
	require.Equal(t, "node-a", holder(t, leases))

	quiet.Store(true)
	require.Eventually(t, func() bool { return holder(t, leases) == "node-b" }, 3*time.Second, 10*time.Millisecond)

	cancel()
	require.NoError(t, <-done)
	require.NoError(t, <-done)
}

// A controller that never starts serving and ignores its stop ends the process
// before the lease expires, and does not release the lease while it may be alive.
func TestSupervisor_StuckControllerEndsTheProcess(t *testing.T) {
	leases := newMemLeaseStore()
	sup := NewSupervisorWithStores(quick("node-a", func(context.Context) error { return errors.New("connection refused") }),
		filepath.Join(t.TempDir(), "ctrl.db"), leases, newMemSnapshotStore())
	heldAtExit := make(chan string, 1)
	sup.exit = func(int) { heldAtExit <- holder(t, leases) }

	ctx, cancel := context.WithCancel(context.Background())
	stuck, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- sup.Run(ctx, func(context.Context, func(boltz.Db)) error { <-stuck; return nil })
	}()
	select {
	case node := <-heldAtExit:
		require.Equal(t, "node-a", node)
	case <-time.After(10 * time.Second):
		t.Fatal("a stuck controller kept its process")
	}
	cancel()
	close(stuck)
	require.NoError(t, <-done)
}

func TestProbeFromConfig(t *testing.T) {
	var status atomic.Int64
	status.Store(http.StatusOK)
	var path atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		w.WriteHeader(int(status.Load()))
	}))
	srv.TLS = pqtls.NewConfig()
	srv.StartTLS()
	_, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "https://"), ":")

	cfg := filepath.Join(t.TempDir(), "ctrl.yaml")
	require.NoError(t, os.WriteFile(cfg, []byte("web:\n  - name: all\n    bindPoints:\n      - interface: 0.0.0.0:"+port+"\n"), 0o600))
	ask, err := ProbeFromConfig(cfg)
	require.NoError(t, err)

	require.NoError(t, ask(context.Background()))
	require.Equal(t, "/edge/client/v1/external-jwt-signers", path.Load())
	status.Store(http.StatusServiceUnavailable)
	require.Error(t, ask(context.Background()))
	srv.Close()
	require.Error(t, ask(context.Background()))

	require.NoError(t, os.WriteFile(cfg, []byte("db: x\n"), 0o600))
	_, err = ProbeFromConfig(cfg)
	require.Error(t, err)
}
