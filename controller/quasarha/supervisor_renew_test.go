package quasarha

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzozt/storage/boltz"
	"github.com/stretchr/testify/require"
)

// stalledLeaseStore answers nothing for stall, counted from the first renew. Like the
// real clients it gives up when the caller's deadline passes.
type stalledLeaseStore struct {
	*memLeaseStore
	stall time.Duration

	once    sync.Once
	resumed chan struct{}
	renewed chan struct{} // a renew that succeeded after the stall
}

func (s *stalledLeaseStore) CompareAndSwap(ctx context.Context, key string, rev int64, next WriterLease) (bool, LeaseRecord, error) {
	s.once.Do(func() { time.AfterFunc(s.stall, func() { close(s.resumed) }) })
	select {
	case <-s.resumed:
	case <-ctx.Done():
		return false, LeaseRecord{}, ctx.Err()
	}
	ok, rec, err := s.memLeaseStore.CompareAndSwap(ctx, key, rev, next)
	if ok {
		select {
		case s.renewed <- struct{}{}:
		default:
		}
	}
	return ok, rec, err
}

// The 12s datastore stall measured in production must not cost a leader its lease
// under the default TTL, renew interval and RPC timeout.
func TestSupervisor_DatastoreStallDuringRenewKeepsLeadership(t *testing.T) {
	leases := &stalledLeaseStore{
		memLeaseStore: newMemLeaseStore(),
		stall:         12 * time.Second,
		resumed:       make(chan struct{}),
		renewed:       make(chan struct{}, 1),
	}
	sup := NewSupervisorWithStores(Config{NodeID: "node-a"}, filepath.Join(t.TempDir(), "ctrl.db"), leases, newMemSnapshotStore())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	demoted := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- sup.Run(ctx, func(leaderCtx context.Context, _ func(boltz.Db)) error {
			<-leaderCtx.Done()
			close(demoted)
			return nil
		})
	}()

	select {
	case <-leases.renewed:
	case <-demoted:
		t.Fatal("leadership lost during a 12s datastore stall")
	case <-time.After(DefaultLeaseTTL):
		t.Fatal("no successful renew after the stall")
	}

	rec, err := leases.Get(ctx, DefaultLeaseKey)
	require.NoError(t, err)
	require.Equal(t, uint64(1), rec.Lease.Epoch)
	select {
	case <-demoted:
		t.Fatal("leadership lost during a 12s datastore stall")
	default:
	}

	cancel()
	require.NoError(t, <-done)
}

// hungRenewStore grants the lease and then never answers a CompareAndSwap, keeping the
// expiry that the grant recorded.
type hungRenewStore struct {
	*memLeaseStore
	expiresAt chan time.Time
	released  atomic.Bool
}

func (s *hungRenewStore) Create(ctx context.Context, key string, next WriterLease) (bool, LeaseRecord, error) {
	ok, rec, err := s.memLeaseStore.Create(ctx, key, next)
	if ok {
		s.expiresAt <- rec.Lease.ExpiresAt
	}
	return ok, rec, err
}

func (s *hungRenewStore) CompareAndSwap(ctx context.Context, _ string, _ int64, next WriterLease) (bool, LeaseRecord, error) {
	if next.ExpiresAt.Before(next.UpdatedAt) { // only Release writes an expiry in the past
		s.released.Store(true)
	}
	<-ctx.Done()
	return false, LeaseRecord{}, ctx.Err()
}

// A leader whose renew hangs must stop while it still holds the lease, so that no
// successor can start while it is running.
func TestSupervisor_RenewHangDemotesBeforeExpiry(t *testing.T) {
	leases := &hungRenewStore{memLeaseStore: newMemLeaseStore(), expiresAt: make(chan time.Time, 1)}
	sup := NewSupervisorWithStores(Config{
		NodeID:           "node-a",
		LeaseTTL:         8 * time.Second,
		RenewInterval:    time.Second,
		RPCTimeout:       8 * time.Second,
		SnapshotInterval: time.Hour,
	}, filepath.Join(t.TempDir(), "ctrl.db"), leases, newMemSnapshotStore())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	demoted := make(chan time.Time, 1)
	done := make(chan error, 1)
	go func() {
		done <- sup.Run(ctx, func(leaderCtx context.Context, _ func(boltz.Db)) error {
			<-leaderCtx.Done()
			demoted <- time.Now()
			return nil
		})
	}()

	var demotedAt time.Time
	select {
	case demotedAt = <-demoted:
	case <-time.After(30 * time.Second):
		t.Fatal("leader never demoted")
	}
	cancel()
	require.NoError(t, <-done)

	expiresAt := <-leases.expiresAt
	require.Truef(t, demotedAt.Before(expiresAt), "demoted %v after the lease expired", demotedAt.Sub(expiresAt))
	t.Logf("demoted %v before the lease expired", expiresAt.Sub(demotedAt))
	require.False(t, leases.released.Load(), "a fenced leader must not release the lease")
}
