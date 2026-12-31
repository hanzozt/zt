package quasarha

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/storage"
	"github.com/stretchr/testify/require"
)

// boltEnvelope wraps testdata, a file bbolt wrote, as a BoltDB controller did.
func boltEnvelope(t *testing.T, change func(*boltSnapshot)) []byte {
	t.Helper()
	gz, err := os.ReadFile("testdata/bolt.gz")
	require.NoError(t, err)
	r, err := gzip.NewReader(bytes.NewReader(gz))
	require.NoError(t, err)
	db, err := io.ReadAll(r)
	require.NoError(t, err)
	sum := sha256.Sum256(db)
	s := boltSnapshot{Version: 1, Epoch: 5, Owner: "old", SHA256: hex.EncodeToString(sum[:]), DB: gz}
	if change != nil {
		change(&s)
	}
	raw, err := json.Marshal(s)
	require.NoError(t, err)
	return raw
}

func openStore(t *testing.T, path string) storage.Db {
	t.Helper()
	db, err := storage.Open(path, "zt")
	require.NoError(t, err)
	return db
}

func read(db storage.Db, bucket, key string) (got string) {
	_ = db.View(func(tx storage.Tx) error {
		if b := tx.Bucket([]byte(bucket)); b != nil {
			got = string(b.Get([]byte(key)))
		}
		return nil
	})
	return got
}

func write(db storage.Db, bucket, key, val string) error {
	return db.Update(nil, func(ctx storage.MutateContext) error {
		b, err := ctx.Tx().CreateBucketIfNotExists([]byte(bucket))
		if err != nil {
			return err
		}
		return b.Put([]byte(key), []byte(val))
	})
}

func TestRestoreSnapshot(t *testing.T) {
	src := openStore(t, filepath.Join(t.TempDir(), "src"))
	require.NoError(t, write(src, "many", "key-00007", "zapdb"))
	payload, sum, n, err := CaptureSnapshot(src)
	require.NoError(t, err)
	require.NoError(t, src.Close())

	const bolt = "value 49"
	for name, tc := range map[string]struct {
		bolt  func(*boltSnapshot)
		tree  error  // what reading the tree store returns
		zapdb uint64 // epoch of the HZQ2 snapshot, 0 for none
		want  string // "" when nothing may be installed
	}{
		"only bolt":              {want: bolt},
		"zapdb led since":        {zapdb: 6, want: "zapdb"},
		"bolt led since":         {zapdb: 4, want: bolt},
		"tree down, no zapdb":    {tree: errors.New("down")},
		"tree down, zapdb there": {tree: errors.New("down"), zapdb: 6, want: "zapdb"},
		"wrong hash":             {bolt: func(s *boltSnapshot) { s.SHA256 = hex.EncodeToString(make([]byte, 32)) }},
		"short hash":             {bolt: func(s *boltSnapshot) { s.SHA256 = "00" }},
		"unknown version":        {bolt: func(s *boltSnapshot) { s.Version = 9 }},
		"cut short":              {bolt: func(s *boltSnapshot) { s.DB = s.DB[:len(s.DB)/2] }},
	} {
		t.Run(name, func(t *testing.T) {
			snaps := newMemSnapshotStore()
			snaps.tree, snaps.treeErr = map[string][]byte{DefaultSnapshotPath: boltEnvelope(t, tc.bolt)}, tc.tree
			if tc.zapdb > 0 {
				_, err := PublishSnapshot(context.Background(), snaps, DefaultSnapshotPath, payload, sum, n, tc.zapdb, "new", 0, 0, 0, time.Now())
				require.NoError(t, err)
			}
			path := filepath.Join(t.TempDir(), "ctrl.db")
			require.NoError(t, os.WriteFile(path, []byte("local"), 0o600))

			_, restored, err := RestoreSnapshot(context.Background(), snaps, DefaultSnapshotPath, path)
			require.Equal(t, tc.want != "", restored)
			if tc.want == "" {
				require.Error(t, err)
				require.NotErrorIs(t, err, ErrSnapshotNotFound)
				local, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, "local", string(local))
				return
			}
			require.NoError(t, err)
			db := openStore(t, path)
			defer db.Close()
			require.Equal(t, tc.want, read(db, "many", "key-00007"))
		})
	}
}

// severed is one node's path to the lease store, which cut takes away.
type severed struct {
	LeaseStore
	cut atomic.Bool
}

func (s *severed) Get(ctx context.Context, key string) (LeaseRecord, error) {
	if s.cut.Load() {
		return LeaseRecord{}, ErrQuorumLost
	}
	return s.LeaseStore.Get(ctx, key)
}

func (s *severed) CompareAndSwap(ctx context.Context, key string, rev int64, next WriterLease) (bool, LeaseRecord, error) {
	if s.cut.Load() {
		return false, LeaseRecord{}, ErrQuorumLost
	}
	return s.LeaseStore.CompareAndSwap(ctx, key, rev, next)
}

// Losing the first ZapDB leader leaves the next one with the BoltDB data and what
// was written since.
func TestSupervisor_ImportSurvivesLosingTheLeader(t *testing.T) {
	leases, snaps := newMemLeaseStore(), newMemSnapshotStore()
	leases.records[DefaultLeaseKey] = LeaseRecord{Lease: WriterLease{Node: "old", Epoch: 5}, Exists: true}
	snaps.tree = map[string][]byte{DefaultSnapshotPath: boltEnvelope(t, nil)}
	first := &severed{LeaseStore: leases}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 2)
	lead := func(node string, leases LeaseStore) <-chan [2]string {
		path, seen := filepath.Join(t.TempDir(), "ctrl.db"), make(chan [2]string, 8)
		sup := NewSupervisorWithStores(quick(node, func(context.Context) error { return nil }), path, leases, snaps)
		go func() {
			done <- sup.Run(ctx, func(leading context.Context, ready func(storage.Db)) error {
				db, err := storage.Open(path, "zt")
				if err != nil {
					return err
				}
				defer db.Close()
				seen <- [2]string{read(db, "many", "key-00007"), read(db, "zt", "leader")}
				if err := write(db, "zt", "leader", node); err != nil {
					return err
				}
				ready(db)
				<-leading.Done()
				return nil
			})
		}()
		return seen
	}

	require.Equal(t, [2]string{"value 49", ""}, <-lead("node-a", first))
	require.Eventually(t, func() bool {
		_, err := readManifest(ctx, snaps, DefaultSnapshotPath)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
	next := lead("node-b", leases)
	first.cut.Store(true)
	select {
	case got := <-next:
		require.Equal(t, [2]string{"value 49", "node-a"}, got)
	case <-time.After(15 * time.Second):
		t.Fatal("no controller took over")
	}
	cancel()
	require.NoError(t, <-done)
	require.NoError(t, <-done)
}

// encodeTestTreeRead answers a tree read as hanzod does.
func encodeTestTreeRead(query []byte, tree map[string][]byte) []byte {
	var q struct{ Path string }
	_ = json.Unmarshal(query, &q)
	v, ok := tree[q.Path]
	code := treeOK
	if !ok {
		code = treeNotFound
	}
	reply, _ := json.Marshal(map[string]any{"Err": code, "Data": v})
	out := append([]byte{1}, make([]byte, 4+48)...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(reply)))
	return append(out, reply...)
}

func TestTreeRead(t *testing.T) {
	tlsDir, srvTLS := writePurePQTestCertDir(t)
	addr, stop := startTestPurePQZAPLeaseServer(t, srvTLS, map[string][]byte{"/k": []byte("v")})
	defer stop()
	cliTLS, err := LoadPurePQTLSConfig(tlsDir, DefaultQuasarServerName)
	require.NoError(t, err)
	store, err := NewQuasarBinarySnapshotStore([]string{"127.0.0.1:1", addr}, "zt", "node-a", cliTLS, 3*time.Second)
	require.NoError(t, err)

	got, err := store.GetTree(context.Background(), "/k")
	require.NoError(t, err)
	require.Equal(t, "v", string(got))
	_, err = store.GetTree(context.Background(), "/none")
	require.ErrorIs(t, err, ErrSnapshotNotFound)

	whole := encodeTestTreeRead([]byte(`{"path":"/k"}`), map[string][]byte{"/k": []byte("v")})
	for n := range whole {
		_, err := decodeTreeRead(whole[:n])
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrSnapshotNotFound)
	}
}
