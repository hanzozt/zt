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
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/storage/boltz"
	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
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
	mu   sync.Mutex
	data map[string][]byte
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

func (m *memSnapshotStore) Put(_ context.Context, path string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	m.data[path] = cp
	return nil
}

type fakeBoltzDB struct {
	boltz.Db
	bdb       *bbolt.DB
	mu        sync.Mutex
	listeners []func(boltz.MutateContext)
}

func (f *fakeBoltzDB) StreamToWriter(w io.Writer) error {
	return f.bdb.View(func(tx *bbolt.Tx) error {
		_, err := tx.WriteTo(w)
		return err
	})
}

func (f *fakeBoltzDB) AddTxCompleteListener(listener func(boltz.MutateContext)) {
	f.mu.Lock()
	f.listeners = append(f.listeners, listener)
	f.mu.Unlock()
}

func (f *fakeBoltzDB) notifyTx() {
	f.mu.Lock()
	ls := append([]func(boltz.MutateContext){}, f.listeners...)
	f.mu.Unlock()
	for _, fn := range ls {
		fn(nil)
	}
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
	recA, won, err := TryAcquire(ctx, client, DefaultLeaseKey, "node-a", "zt-api.hanzo.ai", 15*time.Second, now)
	require.NoError(t, err)
	require.True(t, won)
	require.Equal(t, uint64(1), recA.Lease.Epoch)

	// Node B cannot steal unexpired lease.
	_, wonB, err := TryAcquire(ctx, client, DefaultLeaseKey, "node-b", "zt-api.hanzo.ai", 15*time.Second, now.Add(5*time.Second))
	require.NoError(t, err)
	require.False(t, wonB)

	// Node A renews at epoch 1.
	recA2, err := Renew(ctx, client, recA, 15*time.Second, now.Add(4*time.Second))
	require.NoError(t, err)
	require.Equal(t, uint64(1), recA2.Lease.Epoch)
	require.Greater(t, recA2.ModRev, recA.ModRev)

	// After lease expiry, Node B takes over monotonically at epoch 2.
	recB, wonB, err := TryAcquire(ctx, client, DefaultLeaseKey, "node-b", "zt-api.hanzo.ai", 15*time.Second, now.Add(25*time.Second))
	require.NoError(t, err)
	require.True(t, wonB)
	require.Equal(t, uint64(2), recB.Lease.Epoch)

	// Stale Node A renew is fenced!
	_, err = Renew(ctx, client, recA2, 15*time.Second, now.Add(26*time.Second))
	require.ErrorIs(t, err, ErrFenced)

	// Node B releases cleanly; Node A can take over immediately at epoch 3.
	require.NoError(t, Release(ctx, client, recB, now.Add(27*time.Second)))
	recA3, wonA3, err := TryAcquire(ctx, client, DefaultLeaseKey, "node-a", "zt-api.hanzo.ai", 15*time.Second, now.Add(27*time.Second))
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

// --- 2. Native Pure-PQ mTLS 1.3 ZAP Client Wire Round-Trip Test ---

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

func TestQuasarZAPClient_PurePQRoundTrip(t *testing.T) {
	srvTLS, cliTLS := generateTestPurePQPKI(t)

	// In-process mock hanzod:9182 Pure-PQ ZAP server speaking exact 0x39/0x3A/0x3D wire format.
	var mu sync.Mutex
	znodes := map[string][]byte{}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Handshake.
				hs, err := readLEFrame(c)
				if err != nil {
					return
				}
				if _, ok := decodeZAPNodeIDHandshake(hs); !ok {
					return
				}
				_ = writeLEFrame(c, encodeZAPNodeIDHandshake("hanzod-mock"))

				for {
					frame, err := readLEFrame(c)
					if err != nil {
						return
					}
					corrID, flag, inner, ok := unwrapZAPCorrelated(frame)
					if !ok || flag != zapReqFlagReq {
						continue
					}
					op, payload, ok := decodeZAPRaw(inner)
					if !ok {
						continue
					}
					switch op {
					case zapOpClientReadLinearizable:
						var req wireKeeperReq
						_ = json.Unmarshal(payload, &req)
						mu.Lock()
						v, exists := znodes[req.Path]
						mu.Unlock()
						var kresp wireKeeperResp
						kresp.XID = req.XID
						kresp.Op = req.Op
						if !exists {
							kresp.Err = zkNoNode
						} else {
							b64 := base64.StdEncoding.EncodeToString(v)
							kresp.Err = zkOK
							kresp.Data = &b64
						}
						kraw, _ := json.Marshal(&kresp)
						var respBuf bytes.Buffer
						respBuf.WriteByte(1) // ok
						_ = binary.Write(&respBuf, binary.BigEndian, uint32(0))
						_ = binary.Write(&respBuf, binary.BigEndian, uint64(1)) // epoch
						_ = binary.Write(&respBuf, binary.BigEndian, uint64(1)) // height
						respBuf.Write(make([]byte, 32))                         // state_hash
						_ = binary.Write(&respBuf, binary.BigEndian, uint32(len(kraw)))
						respBuf.Write(kraw)
						out := wrapZAPCorrelated(corrID, zapReqFlagResp, encodeZAPRaw(zapOpClientReadLinearizable, respBuf.Bytes()))
						_ = writeLEFrame(c, out)

					case zapOpClientApplyBatch:
						r := binReaderBE{b: payload}
						reqID, _ := r.u64()
						_, _ = r.boolVal()
						n, _ := r.u32()
						var items [][]byte
						for i := uint32(0); i < n; i++ {
							it, _ := r.bytesCopy()
							items = append(items, it)
						}
						// Immediate correlated ACK.
						var ackBuf bytes.Buffer
						ackBuf.WriteByte(1)
						_ = binary.Write(&ackBuf, binary.BigEndian, uint64(1))
						_ = binary.Write(&ackBuf, binary.BigEndian, uint32(0))
						_ = writeLEFrame(c, wrapZAPCorrelated(corrID, zapReqFlagResp, encodeZAPRaw(zapOpClientApplyBatch, ackBuf.Bytes())))

						// Execute OP_MULTI.
						var mut wireMutation
						_ = json.Unmarshal(items[0], &mut)
						mu.Lock()
						for _, sub := range mut.Request.SubRequests {
							switch sub.Op {
							case opCreateIfNotExists:
								if _, exists := znodes[sub.Path]; !exists {
									znodes[sub.Path] = nil
								}
							case opSet:
								raw, _ := base64.StdEncoding.DecodeString(*sub.Data)
								znodes[sub.Path] = raw
							}
						}
						mu.Unlock()

						kraw, _ := json.Marshal(&wireKeeperResp{XID: 1, Err: zkOK, Op: opMulti})
						var repBuf bytes.Buffer
						_ = binary.Write(&repBuf, binary.BigEndian, reqID)
						repBuf.WriteByte(1) // ok
						_ = binary.Write(&repBuf, binary.BigEndian, uint32(0))
						_ = binary.Write(&repBuf, binary.BigEndian, uint64(1)) // epoch
						_ = binary.Write(&repBuf, binary.BigEndian, uint64(2)) // height
						repBuf.Write(make([]byte, 32))                         // state_hash
						_ = binary.Write(&repBuf, binary.BigEndian, uint32(1)) // 1 result
						_ = binary.Write(&repBuf, binary.BigEndian, uint32(len(kraw)))
						repBuf.Write(kraw)
						_ = binary.Write(&repBuf, binary.BigEndian, uint32(0)) // item err
						repBuf.WriteByte(0)                                    // no cert
						_ = writeLEFrame(c, encodeZAPRaw(zapOpClientApplyReply, repBuf.Bytes()))
					}
				}
			}(conn)
		}
	}()

	// The first member has no hanzod (a VM guest's node IP): the client must
	// skip it and use the next.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	dead := deadLn.Addr().String()
	require.NoError(t, deadLn.Close())

	cli, err := NewQuasarZAPClient([]string{dead, ln.Addr().String()}, "zt-node-a", cliTLS, 5*time.Second)
	require.NoError(t, err)

	ctx := context.Background()
	// Initially missing -> ErrSnapshotNotFound.
	_, err = cli.Get(ctx, DefaultSnapshotPath)
	require.ErrorIs(t, err, ErrSnapshotNotFound)

	// Put 512 KiB payload (larger than real 429 KB ctrl.db.gz) and read back linearly.
	payload := bytes.Repeat([]byte("HANZO-QUASAR-ZT-SNAPSHOT-"), 20480)
	require.NoError(t, cli.Put(ctx, DefaultSnapshotPath, payload))

	got, err := cli.Get(ctx, DefaultSnapshotPath)
	require.NoError(t, err)
	require.Equal(t, payload, got)
}

// --- 3. BoltDB Snapshot Capture, Verification, and Atomic Restore ---

func TestSnapshotCaptureAndRestore_IntegrityChecks(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src.db")
	dstPath := filepath.Join(dir, "dst.db")

	bdb, err := bbolt.Open(srcPath, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, bdb.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte("services"))
		if err != nil {
			return err
		}
		return b.Put([]byte("cloud"), []byte("cloud.zt:9653"))
	}))
	defer bdb.Close()

	raw, sumHex, rawBytes, err := CaptureSnapshot(&fakeBoltzDB{bdb: bdb}, 7, "node-a", time.Now())
	require.NoError(t, err)
	require.NotEmpty(t, sumHex)
	require.Greater(t, rawBytes, int64(0))

	// Valid restore installs verified BoltDB.
	env, restored, err := RestoreSnapshot(raw, dstPath)
	require.NoError(t, err)
	require.True(t, restored)
	require.Equal(t, uint64(7), env.Epoch)

	// Re-applying identical snapshot is a clean no-op.
	_, restoredAgain, err := RestoreSnapshot(raw, dstPath)
	require.NoError(t, err)
	require.False(t, restoredAgain)

	// Verify restored BoltDB actually contains the exact key.
	rb, err := bbolt.Open(dstPath, 0o600, &bbolt.Options{ReadOnly: true})
	require.NoError(t, err)
	require.NoError(t, rb.View(func(tx *bbolt.Tx) error {
		val := tx.Bucket([]byte("services")).Get([]byte("cloud"))
		require.Equal(t, "cloud.zt:9653", string(val))
		return nil
	}))
	require.NoError(t, rb.Close())

	// Tampered SHA-256 must be rejected without touching dstPath.
	var tampered SnapshotEnvelope
	require.NoError(t, json.Unmarshal(raw, &tampered))
	tampered.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	tamperedRaw, _ := json.Marshal(&tampered)
	_, _, err = RestoreSnapshot(tamperedRaw, filepath.Join(dir, "bad.db"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "sha256 mismatch")
}

// --- 4. Two-Node Supervisor Promotion, Snapshot Handoff, and Fail-Closed Demotion ---

func TestSupervisor_GracefulHandoffAndFailClosedDemotion(t *testing.T) {
	leases := newMemLeaseStore()
	snaps := newMemSnapshotStore()
	dirA := t.TempDir()
	dirB := t.TempDir()
	dbPathA := filepath.Join(dirA, "ctrl.db")
	dbPathB := filepath.Join(dirB, "ctrl.db")

	cfgA := Config{
		NodeID:           "node-a",
		NodeAddr:         "zt-api.hanzo.ai",
		LeaseKey:         DefaultLeaseKey,
		SnapshotPath:     DefaultSnapshotPath,
		LeaseTTL:         2 * time.Second,
		RenewInterval:    150 * time.Millisecond,
		AcquireInterval:  50 * time.Millisecond,
		SnapshotInterval: 100 * time.Millisecond,
		RPCTimeout:       time.Second,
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

	// Run Node A: writes BoltDB state, notifies tx listener, then waits for cancelA.
	doneA := make(chan error, 1)
	go func() {
		doneA <- supA.Run(ctxA, func(leaderCtx context.Context, onDBReady func(db boltz.Db)) error {
			bdb, err := bbolt.Open(dbPathA, 0o600, nil)
			if err != nil {
				return err
			}
			defer bdb.Close()
			if err := bdb.Update(func(tx *bbolt.Tx) error {
				b, err := tx.CreateBucketIfNotExists([]byte("zt"))
				if err != nil {
					return err
				}
				return b.Put([]byte("terminator"), []byte("edge-a:77"))
			}); err != nil {
				return err
			}
			fdb := &fakeBoltzDB{bdb: bdb}
			onDBReady(fdb)
			fdb.notifyTx()
			close(aStarted)
			<-leaderCtx.Done()
			return nil
		})
	}()

	<-aStarted

	// Start Node B as standby while Node A holds the lease.
	doneB := make(chan error, 1)
	go func() {
		doneB <- supB.Run(ctxB, func(leaderCtx context.Context, onDBReady func(db boltz.Db)) error {
			bdb, err := bbolt.Open(dbPathB, 0o600, nil)
			if err != nil {
				return err
			}
			defer bdb.Close()
			var got string
			_ = bdb.View(func(tx *bbolt.Tx) error {
				if b := tx.Bucket([]byte("zt")); b != nil {
					got = string(b.Get([]byte("terminator")))
				}
				return nil
			})
			select {
			case bPromoted <- got:
			default:
			}
			onDBReady(&fakeBoltzDB{bdb: bdb})
			<-leaderCtx.Done()
			bDemoted.Store(true)
			return nil
		})
	}()

	// Gracefully stop Node A -> flushes snapshot & releases lease -> Node B promotes with restored DB!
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

// A leader whose controller is up but not serving gives the lease up, and a
// healthy standby takes it.
func TestSupervisor_UnservedLeaderHandsOff(t *testing.T) {
	leases := newMemLeaseStore()
	snaps := newMemSnapshotStore()
	cfg := Config{
		LeaseKey:         DefaultLeaseKey,
		SnapshotPath:     DefaultSnapshotPath,
		LeaseTTL:         600 * time.Millisecond,
		RenewInterval:    50 * time.Millisecond,
		AcquireInterval:  20 * time.Millisecond,
		SnapshotInterval: time.Hour,
		RPCTimeout:       time.Second,
	}
	cfgA, cfgB := cfg, cfg
	cfgA.NodeID, cfgA.NodeAddr = "node-a", "10.0.0.1:6262"
	cfgB.NodeID, cfgB.NodeAddr = "node-b", "10.0.0.2:6262"

	sick := errors.New("edge api refused")
	supA := NewSupervisorWithStores(cfgA, filepath.Join(t.TempDir(), "ctrl.db"), leases, snaps).
		WithHealth(func(context.Context) error { return sick })
	supB := NewSupervisorWithStores(cfgB, filepath.Join(t.TempDir(), "ctrl.db"), leases, snaps).
		WithHealth(func(context.Context) error { return nil })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	run := func(sup *Supervisor, path string, led chan<- struct{}) chan error {
		done := make(chan error, 1)
		go func() {
			done <- sup.Run(ctx, func(leaderCtx context.Context, onDBReady func(db boltz.Db)) error {
				bdb, err := bbolt.Open(path, 0o600, nil)
				if err != nil {
					return err
				}
				defer bdb.Close()
				onDBReady(&fakeBoltzDB{bdb: bdb})
				select {
				case led <- struct{}{}:
				default:
				}
				<-leaderCtx.Done()
				return nil
			})
		}()
		return done
	}

	aLed := make(chan struct{}, 1)
	bLed := make(chan struct{}, 1)
	doneA := run(supA, filepath.Join(t.TempDir(), "a.db"), aLed)
	select {
	case <-aLed:
	case <-time.After(2 * time.Second):
		t.Fatal("node-a never led")
	}
	doneB := run(supB, filepath.Join(t.TempDir(), "b.db"), bLed)

	select {
	case <-bLed:
	case <-time.After(5 * time.Second):
		t.Fatal("node-b never took the lease from an unserved leader")
	}
	rec, err := leases.Get(ctx, DefaultLeaseKey)
	require.NoError(t, err)
	require.Equal(t, "node-b", rec.Lease.Node)

	cancel()
	require.NoError(t, <-doneA)
	require.NoError(t, <-doneB)
}

func TestSupervisor_HungControllerExits(t *testing.T) {
	cfg := Config{
		LeaseKey:         DefaultLeaseKey,
		SnapshotPath:     DefaultSnapshotPath,
		NodeID:           "node-a",
		NodeAddr:         "10.0.0.1:6262",
		LeaseTTL:         600 * time.Millisecond,
		RenewInterval:    50 * time.Millisecond,
		AcquireInterval:  20 * time.Millisecond,
		SnapshotInterval: time.Hour,
		RPCTimeout:       time.Second,
	}
	sup := NewSupervisorWithStores(cfg, filepath.Join(t.TempDir(), "ctrl.db"), newMemLeaseStore(), newMemSnapshotStore()).
		WithHealth(func(context.Context) error { return errors.New("hung") })
	exited := make(chan int, 1)
	sup.exit = func(code int) { exited <- code }

	release := make(chan struct{})
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "a.db")
	go func() {
		_ = sup.Run(ctx, func(_ context.Context, onDBReady func(db boltz.Db)) error {
			bdb, err := bbolt.Open(path, 0o600, nil)
			if err != nil {
				return err
			}
			defer bdb.Close()
			onDBReady(&fakeBoltzDB{bdb: bdb})
			<-release // ignores leaderCtx: a hung controller
			return nil
		})
	}()

	select {
	case code := <-exited:
		require.Equal(t, 1, code)
	case <-time.After(5 * time.Second):
		t.Fatal("a demoted controller that never stopped did not exit the process")
	}
}
