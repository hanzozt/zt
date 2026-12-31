// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/storage"
	"github.com/stretchr/testify/require"
	"lux.network/zapdb/bucket"
)

// --- In-memory test doubles ---

type memLeaseStore struct {
	mu      sync.Mutex
	rev     int64
	records map[string]LeaseRecord
	failErr error
}

func newMemLeaseStore() *memLeaseStore {
	return &memLeaseStore{records: make(map[string]LeaseRecord)}
}

func (m *memLeaseStore) setFail(err error) {
	m.mu.Lock()
	m.failErr = err
	m.mu.Unlock()
}

func (m *memLeaseStore) Get(_ context.Context, key string) (LeaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failErr != nil {
		return LeaseRecord{}, m.failErr
	}
	rec, ok := m.records[key]
	if !ok {
		return LeaseRecord{Exists: false}, nil
	}
	return rec, nil
}

func (m *memLeaseStore) Create(_ context.Context, key string, next WriterLease) (bool, LeaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failErr != nil {
		return false, LeaseRecord{}, m.failErr
	}
	if cur, ok := m.records[key]; ok {
		return false, cur, nil
	}
	m.rev++
	rec := LeaseRecord{Lease: next, ModRev: m.rev, Exists: true}
	m.records[key] = rec
	return true, rec, nil
}

func (m *memLeaseStore) CompareAndSwap(_ context.Context, key string, expectedModRev int64, next WriterLease) (bool, LeaseRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failErr != nil {
		return false, LeaseRecord{}, m.failErr
	}
	cur, ok := m.records[key]
	if !ok || cur.ModRev != expectedModRev {
		return false, cur, nil
	}
	m.rev++
	rec := LeaseRecord{Lease: next, ModRev: m.rev, Exists: true}
	m.records[key] = rec
	return true, rec, nil
}

type memSnapshotStore struct {
	mu      sync.Mutex
	data    map[string][]byte
	maxPut  int
	putKeys []string

	tree    map[string][]byte // what a BoltDB controller left behind
	treeErr error
}

func newMemSnapshotStore() *memSnapshotStore {
	return &memSnapshotStore{data: make(map[string][]byte)}
}

func (m *memSnapshotStore) Get(_ context.Context, path string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[path]
	if !ok {
		return nil, ErrSnapshotNotFound
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func (m *memSnapshotStore) GetTree(_ context.Context, path string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.treeErr != nil {
		return nil, m.treeErr
	}
	v, ok := m.tree[path]
	if !ok {
		return nil, ErrSnapshotNotFound
	}
	return v, nil
}

func (m *memSnapshotStore) Put(_ context.Context, path string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(data) > m.maxPut {
		m.maxPut = len(data)
	}
	m.putKeys = append(m.putKeys, path)
	cp := make([]byte, len(data))
	copy(cp, data)
	m.data[path] = cp
	return nil
}

// --- 1. Hanzod HTTP Lease Client Tests ---

func TestHanzodLeaseClient_LifecycleAndFencing(t *testing.T) {
	store := newMemLeaseStore()
	const wantToken = "test-ha-lease-secret"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/ha/leases":
			rec, _ := store.Get(r.Context(), r.URL.Query().Get("key"))
			resp := map[string]any{"ok": true, "exists": rec.Exists, "mod_rev": rec.ModRev, "key": r.URL.Query().Get("key")}
			if rec.Exists {
				resp["value"] = rec.Lease
			}
			_ = json.NewEncoder(w).Encode(resp)
		case "/v1/ha/leases/create":
			var req struct {
				Key     string      `json:"key"`
				Service string      `json:"service"`
				Value   WriterLease `json:"value"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			require.Equal(t, "zt", req.Service)
			ok, rec, _ := store.Create(r.Context(), req.Key, req.Value)
			if !ok {
				w.WriteHeader(http.StatusConflict)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": ok, "exists": rec.Exists, "mod_rev": rec.ModRev, "value": rec.Lease})
		case "/v1/ha/leases/cas":
			var req struct {
				Key            string      `json:"key"`
				Service        string      `json:"service"`
				ExpectedModRev int64       `json:"expected_mod_rev"`
				Value          WriterLease `json:"value"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			ok, rec, _ := store.CompareAndSwap(r.Context(), req.Key, req.ExpectedModRev, req.Value)
			if !ok {
				w.WriteHeader(http.StatusConflict)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": ok, "exists": rec.Exists, "mod_rev": rec.ModRev, "value": rec.Lease})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tokFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokFile, []byte(wantToken+"\n"), 0o600))

	client, err := NewHanzodLeaseClient(Config{
		Endpoints: []string{srv.URL},
		Service:   "zt",
		TokenFile: tokFile,
	})
	require.NoError(t, err)

	ctx := context.Background()
	now := time.Now().UTC()

	// Node A acquires epoch 1.
	recA, won, err := TryAcquire(ctx, client, DefaultLeaseKey, "node-a", "ctrl.example.com", 15*time.Second, now)
	require.NoError(t, err)
	require.True(t, won)
	require.Equal(t, uint64(1), recA.Lease.Epoch)

	// Node B cannot steal unexpired lease.
	_, wonB, err := TryAcquire(ctx, client, DefaultLeaseKey, "node-b", "ctrl.example.com", 15*time.Second, now.Add(5*time.Second))
	require.NoError(t, err)
	require.False(t, wonB)

	// Node A renews at epoch 1.
	recA2, err := Renew(ctx, client, recA, 15*time.Second, now.Add(4*time.Second))
	require.NoError(t, err)
	require.Equal(t, uint64(1), recA2.Lease.Epoch)
	require.Greater(t, recA2.ModRev, recA.ModRev)

	// After lease expiry, Node B takes over monotonically at epoch 2.
	recB, wonB, err := TryAcquire(ctx, client, DefaultLeaseKey, "node-b", "ctrl.example.com", 15*time.Second, now.Add(25*time.Second))
	require.NoError(t, err)
	require.True(t, wonB)
	require.Equal(t, uint64(2), recB.Lease.Epoch)

	// Stale Node A renew is fenced!
	_, err = Renew(ctx, client, recA2, 15*time.Second, now.Add(26*time.Second))
	require.ErrorIs(t, err, ErrFenced)

	// Node B releases cleanly; Node A can take over immediately at epoch 3.
	require.NoError(t, Release(ctx, client, recB, now.Add(27*time.Second)))
	recA3, wonA3, err := TryAcquire(ctx, client, DefaultLeaseKey, "node-a", "ctrl.example.com", 15*time.Second, now.Add(27*time.Second))
	require.NoError(t, err)
	require.True(t, wonA3)
	require.Equal(t, uint64(3), recA3.Lease.Epoch)

	// Simulate an ambiguous client timeout: server commits our own renewal at a newer ModRev
	// while client still holds stale recA3.ModRev. Renew must reconcile instead of self-fencing!
	recCommitted, err := Renew(ctx, client, recA3, 15*time.Second, now.Add(30*time.Second))
	require.NoError(t, err)
	require.Greater(t, recCommitted.ModRev, recA3.ModRev)

	recRecovered, err := Renew(ctx, client, recA3, 15*time.Second, now.Add(34*time.Second))
	require.NoError(t, err)
	require.Equal(t, uint64(3), recRecovered.Lease.Epoch)
	require.Greater(t, recRecovered.ModRev, recCommitted.ModRev)
}

// --- 2. Pure Binary ZAP (0x40..0x45) Over Pure-PQ mTLS 1.3 Round-Trip Test ---

func generateTestPurePQPKI(t *testing.T) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-pq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	issueLeaf := func(serial int64, cn string, dnsNames []string) tls.Certificate {
		leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     dnsNames,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
		require.NoError(t, err)
		return tls.Certificate{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	srvCert := issueLeaf(2, "hanzod-server", []string{"hanzo-pq-zap.internal", "localhost"})
	cliCert := issueLeaf(3, "zt-client", []string{"zt"})

	serverTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{srvCert},
		ClientCAs:        roots,
		ClientAuth:       tls.RequireAndVerifyClientCert,
	}
	clientTLS = BuildPurePQTLSConfig(cliCert, roots, "hanzo-pq-zap.internal")
	return serverTLS, clientTLS
}

func TestQuasarBinaryZAP_PurePQRoundTripAndFailover(t *testing.T) {
	srvTLS, cliTLS := generateTestPurePQPKI(t)
	addr, stop := startTestPurePQZAPLeaseServer(t, srvTLS, nil)
	defer stop()

	cli, err := NewQuasarZAPLeaseClient(Config{
		Endpoints:  []string{"zap+pq://127.0.0.1:1", "zap+pq://" + addr},
		Service:    "zt",
		NodeID:     "zt-node-a",
		RPCTimeout: 5 * time.Second,
	}, cliTLS)
	require.NoError(t, err)
	defer cli.Close()

	store := cli.AsSnapshotStore()
	ctx := context.Background()

	// Missing key returns ErrSnapshotNotFound.
	_, err = store.Get(ctx, DefaultSnapshotPath)
	require.ErrorIs(t, err, ErrSnapshotNotFound)

	// Write raw binary payload (non-UTF8, zero JSON/base64) and overwrite via cached mod_rev.
	raw1 := bytes.Repeat([]byte{0x00, 0xFF, 0x7F, 0x48, 0x5A, 0x51, 0x32, 0x01}, 16*1024)
	require.NoError(t, store.Put(ctx, DefaultSnapshotPath+"/chunks/0/0", raw1))
	got1, err := store.Get(ctx, DefaultSnapshotPath+"/chunks/0/0")
	require.NoError(t, err)
	require.Equal(t, raw1, got1)

	raw2 := bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF}, 8*1024)
	require.NoError(t, store.Put(ctx, DefaultSnapshotPath+"/chunks/0/0", raw2))
	got2, err := store.Get(ctx, DefaultSnapshotPath+"/chunks/0/0")
	require.NoError(t, err)
	require.Equal(t, raw2, got2)

	// Verify second independent client overwrites the same key cleanly via conflict reconciliation.
	cli2, err := NewQuasarZAPLeaseClient(Config{
		Endpoints:  []string{"zap+pq://" + addr},
		Service:    "zt",
		NodeID:     "zt-node-b",
		RPCTimeout: 5 * time.Second,
	}, cliTLS)
	require.NoError(t, err)
	defer cli2.Close()

	raw3 := []byte{0x48, 0x5A, 0x51, 0x32, 0x02, 0x00, 0x01, 0x00}
	require.NoError(t, cli2.AsSnapshotStore().Put(ctx, DefaultSnapshotPath+"/chunks/0/0", raw3))
	got3, err := store.Get(ctx, DefaultSnapshotPath+"/chunks/0/0")
	require.NoError(t, err)
	require.Equal(t, raw3, got3)
}

// --- 3. Pure-Binary HZQ2 Chunked ZapDB Snapshot Capture, Verification, and Atomic Restore ---

func TestSnapshotCaptureAndRestore_ChunkedBinaryZapDB(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src.db")
	dstPath := filepath.Join(dir, "dst.db")

	srcDB, err := storage.Open(srcPath, "zt")
	require.NoError(t, err)
	require.NoError(t, srcDB.Update(nil, func(ctx storage.MutateContext) error {
		b, err := ctx.Tx().CreateBucketIfNotExists([]byte("services"))
		if err != nil {
			return err
		}
		if err := b.Put([]byte("cloud"), []byte("cloud.zt:9653")); err != nil {
			return err
		}
		// Write enough incompressible-ish data to guarantee multiple binary chunks at 16 KiB.
		blob := make([]byte, 48*1024)
		_, _ = rand.Read(blob)
		return b.Put([]byte("random-blob"), blob)
	}))
	defer srcDB.Close()

	payload, sum, rawBytes, err := CaptureSnapshot(srcDB)
	require.NoError(t, err)
	require.Greater(t, rawBytes, int64(48*1024))
	require.Greater(t, len(payload), minSnapshotChunkBytes)

	snaps := newMemSnapshotStore()
	ctx := context.Background()
	manifest, err := PublishSnapshot(ctx, snaps, DefaultSnapshotPath, payload, sum, rawBytes, 7, "node-a", 0, minSnapshotChunkBytes, 0, time.Now())
	require.NoError(t, err)
	require.Greater(t, int(manifest.ChunkCount), 1, "expected multi-chunk binary snapshot")
	require.LessOrEqual(t, snaps.maxPut, minSnapshotChunkBytes, "every ZAP frame must stay bounded")
	require.Equal(t, DefaultSnapshotPath, snaps.putKeys[len(snaps.putKeys)-1], "manifest must commit atomically LAST")

	// Valid restore installs verified ZapDB.
	gotManifest, restored, err := RestoreSnapshot(ctx, snaps, DefaultSnapshotPath, dstPath)
	require.NoError(t, err)
	require.True(t, restored)
	require.Equal(t, uint64(7), gotManifest.Epoch)
	require.Equal(t, sum, gotManifest.SHA256)

	// Re-applying identical snapshot is a clean no-op (zero rewrite).
	_, restoredAgain, err := RestoreSnapshot(ctx, snaps, DefaultSnapshotPath, dstPath)
	require.NoError(t, err)
	require.False(t, restoredAgain)

	// Verify restored ZapDB actually contains the exact key.
	rb, err := bucket.Open(dstPath, &bucket.Options{ReadOnly: true})
	require.NoError(t, err)
	require.NoError(t, rb.View(func(tx storage.Tx) error {
		val := tx.Bucket([]byte("services")).Get([]byte("cloud"))
		require.Equal(t, "cloud.zt:9653", string(val))
		return nil
	}))
	require.NoError(t, rb.Close())

	// Tampered SHA-256 in binary manifest must be rejected without touching target path.
	tampered := manifest
	tampered.SHA256[0] ^= 0xFF
	tamperedRaw, err := EncodeManifest(tampered)
	require.NoError(t, err)
	require.NoError(t, snaps.Put(ctx, DefaultSnapshotPath, tamperedRaw))

	badPath := filepath.Join(dir, "bad.db")
	_, _, err = RestoreSnapshot(ctx, snaps, DefaultSnapshotPath, badPath)
	require.Error(t, err)
	require.Contains(t, err.Error(), "sha256 mismatch")
	_, statErr := os.Stat(badPath)
	require.True(t, os.IsNotExist(statErr))
}

// --- 4. Two-Node Supervisor Promotion, Pure-Binary ZapDB Handoff, and Fail-Closed Demotion ---

func TestSupervisor_GracefulHandoffAndFailClosedDemotion(t *testing.T) {
	leases := newMemLeaseStore()
	snaps := newMemSnapshotStore()
	dirA := t.TempDir()
	dirB := t.TempDir()
	dbPathA := filepath.Join(dirA, "ctrl.db")
	dbPathB := filepath.Join(dirB, "ctrl.db")

	cfgA := Config{
		NodeID:                "node-a",
		NodeAddr:              "ctrl.example.com",
		LeaseKey:              DefaultLeaseKey,
		SnapshotPath:          DefaultSnapshotPath,
		LeaseTTL:              2 * time.Second,
		RenewInterval:         150 * time.Millisecond,
		AcquireInterval:       50 * time.Millisecond,
		SnapshotInterval:      100 * time.Millisecond,
		SnapshotMaxChunkBytes: minSnapshotChunkBytes,
		RPCTimeout:            time.Second,
	}
	cfgB := cfgA
	cfgB.NodeID = "node-b"

	supA := NewSupervisorWithStores(cfgA, dbPathA, leases, snaps)
	supB := NewSupervisorWithStores(cfgB, dbPathB, leases, snaps)

	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()

	aStarted := make(chan struct{})
	bPromoted := make(chan string, 1)
	var bDemoted atomic.Bool

	// Run Node A: writes ZapDB state via storage.Open, then waits for cancelA.
	doneA := make(chan error, 1)
	go func() {
		doneA <- supA.Run(ctxA, func(leaderCtx context.Context, onDBReady func(db storage.Db)) error {
			zdb, err := storage.Open(dbPathA, "zt")
			if err != nil {
				return err
			}
			defer zdb.Close()
			onDBReady(zdb)
			if err := zdb.Update(nil, func(ctx storage.MutateContext) error {
				b, err := ctx.Tx().CreateBucketIfNotExists([]byte("zt"))
				if err != nil {
					return err
				}
				return b.Put([]byte("terminator"), []byte("edge-a:77"))
			}); err != nil {
				return err
			}
			close(aStarted)
			<-leaderCtx.Done()
			return nil
		})
	}()

	<-aStarted

	// Start Node B as standby while Node A holds the lease.
	doneB := make(chan error, 1)
	go func() {
		doneB <- supB.Run(ctxB, func(leaderCtx context.Context, onDBReady func(db storage.Db)) error {
			zdb, err := storage.Open(dbPathB, "zt")
			if err != nil {
				return err
			}
			defer zdb.Close()
			var got string
			_ = zdb.View(func(tx storage.Tx) error {
				if b := tx.Bucket([]byte("zt")); b != nil {
					got = string(b.Get([]byte("terminator")))
				}
				return nil
			})
			select {
			case bPromoted <- got:
			default:
			}
			onDBReady(zdb)
			<-leaderCtx.Done()
			bDemoted.Store(true)
			return nil
		})
	}()

	// Gracefully stop Node A -> flushes pure-binary ZapDB snapshot & releases lease -> Node B promotes with restored DB!
	cancelA()
	require.NoError(t, <-doneA)

	select {
	case gotVal := <-bPromoted:
		require.Equal(t, "edge-a:77", gotVal)
	case <-time.After(5 * time.Second):
		t.Fatal("node-b failed to promote after node-a graceful release")
	}

	// Simulate hanzod quorum loss on Node B -> must demote fail-closed before lease expiry!
	leases.setFail(ErrQuorumLost)
	require.Eventually(t, bDemoted.Load, 4*time.Second, 50*time.Millisecond, "node-b must demote fail-closed on quorum loss")

	cancelB()
	require.NoError(t, <-doneB)
}
