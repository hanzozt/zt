package quasarha

import (
	"context"
	"path/filepath"
	"sync"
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
