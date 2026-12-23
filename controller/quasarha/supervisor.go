// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hanzozt/storage/boltz"
	"github.com/sirupsen/logrus"
)

// ActiveRunner starts the ZT controller under leaderCtx and invokes onDBReady
// as soon as boltz.Db is initialized. It must shut down cleanly and return when
// leaderCtx is cancelled.
type ActiveRunner func(leaderCtx context.Context, onDBReady func(db boltz.Db)) error

// Supervisor runs a native hanzod Quasar HA election + snapshot replication
// loop around the ZT controller (zero Raft, zero sidecars, fail-closed).
type Supervisor struct {
	cfg       Config
	leases    LeaseStore
	snapshots SnapshotStore
	dbPath    string
	now       func() time.Time
	log       *logrus.Entry
	healthy   func(ctx context.Context) error
	exit      func(code int)
}

// WithHealth sets the check the leader runs before each lease renew. A leader
// whose controller fails it for half a lease TTL gives the lease up, so a
// controller that is up but not serving cannot hold the mesh.
func (s *Supervisor) WithHealth(check func(ctx context.Context) error) *Supervisor {
	s.healthy = check
	return s
}

// NewSupervisor creates a Supervisor wired to hanzod's `/v1/ha/leases` HTTP API
// and `:9182` Pure-PQ mTLS 1.3 Quasar ZAP coordination port.
func NewSupervisor(cfg Config, dbPath string) (*Supervisor, error) {
	tlsCfg, err := LoadPurePQTLSConfig(cfg.QuasarTLSDir, cfg.QuasarServerName)
	if err != nil {
		return nil, err
	}
	var leaseClient LeaseStore
	if IsZAPLeaseEndpoints(cfg.Endpoints) {
		leaseClient, err = NewQuasarZAPLeaseClient(cfg, tlsCfg)
	} else {
		leaseClient, err = NewHanzodLeaseClient(cfg)
	}
	if err != nil {
		return nil, err
	}
	zapClient, err := NewQuasarZAPClient(snapshotAddrs(cfg), "zt-"+cfg.NodeID, tlsCfg, cfg.RPCTimeout)
	if err != nil {
		return nil, err
	}
	return NewSupervisorWithStores(cfg, dbPath, leaseClient, zapClient), nil
}

// snapshotAddrs is where snapshots are read and written: HA_QUASAR_ZAP_ADDR
// first when set, then every ZAP lease endpoint, so a node whose own address
// has no hanzod (a VM guest's node IP) still reaches the store.
func snapshotAddrs(cfg Config) []string {
	var out []string
	seen := map[string]bool{}
	add := func(a string) {
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	add(strings.TrimSpace(cfg.QuasarZAPAddr))
	if IsZAPLeaseEndpoints(cfg.Endpoints) {
		for _, raw := range cfg.Endpoints {
			add(normalizeZAPLeaseEndpoint(raw))
		}
	}
	return out
}

// NewSupervisorWithStores builds a Supervisor with injected LeaseStore and
// SnapshotStore (used by both production and deterministic unit tests).
func NewSupervisorWithStores(cfg Config, dbPath string, leases LeaseStore, snapshots SnapshotStore) *Supervisor {
	if cfg.LeaseKey == "" {
		cfg.LeaseKey = DefaultLeaseKey
	}
	if cfg.SnapshotPath == "" {
		cfg.SnapshotPath = DefaultSnapshotPath
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = DefaultLeaseTTL
	}
	if cfg.RenewInterval <= 0 {
		cfg.RenewInterval = DefaultRenewInterval
	}
	if cfg.AcquireInterval <= 0 {
		cfg.AcquireInterval = DefaultAcquireInterval
	}
	if cfg.SnapshotInterval <= 0 {
		cfg.SnapshotInterval = DefaultSnapshotInterval
	}
	if cfg.RPCTimeout <= 0 {
		cfg.RPCTimeout = DefaultRPCTimeout
	}
	return &Supervisor{
		cfg:       cfg,
		leases:    leases,
		snapshots: snapshots,
		dbPath:    dbPath,
		now:       time.Now,
		exit:      os.Exit,
		log: logrus.WithFields(logrus.Fields{
			"component": "quasarha",
			"node":      cfg.NodeID,
			"lease_key": cfg.LeaseKey,
		}),
	}
}

// Run loops in standby until this node acquires the hanzod Quasar leader lease,
// restores the latest verified BoltDB snapshot from hanzod:9182, runs the ZT
// controller while renewing the lease and replicating committed BoltDB changes
// to Quasar, and fails closed immediately if fenced or quorum is lost.
func (s *Supervisor) Run(ctx context.Context, runActive ActiveRunner) error {
	s.log.WithFields(logrus.Fields{
		"endpoints":     s.cfg.Endpoints,
		"quasar_zap":    s.cfg.QuasarZAPAddr,
		"snapshot_path": s.cfg.SnapshotPath,
		"ttl":           s.cfg.LeaseTTL.String(),
	}).Info("starting native hanzod Quasar HA supervisor (standby)")

	for {
		if ctx.Err() != nil {
			return nil
		}

		rec, won, err := TryAcquire(ctx, s.leases, s.cfg.LeaseKey, s.cfg.NodeID, s.cfg.NodeAddr, s.cfg.LeaseTTL, s.now())
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.log.WithError(err).Warn("hanzod lease poll failed; staying standby (fail-closed)")
			if !sleepCtx(ctx, s.cfg.AcquireInterval) {
				return nil
			}
			continue
		}
		if !won {
			if !sleepCtx(ctx, s.cfg.AcquireInterval) {
				return nil
			}
			continue
		}

		s.log.WithFields(logrus.Fields{
			"epoch":   rec.Lease.Epoch,
			"mod_rev": rec.ModRev,
		}).Info("acquired hanzod Quasar controller leader lease")

		err = s.runAsLeader(ctx, rec, runActive)
		if err != nil {
			s.log.WithError(err).Warn("active leader term ended")
		}

		if ctx.Err() != nil {
			return nil
		}
		// A node that gave the lease up because its controller stopped serving
		// waits a full TTL so a healthy standby takes it first.
		if errors.Is(err, ErrUnserved) && !sleepCtx(ctx, s.cfg.LeaseTTL) {
			return nil
		}
		// Brief cool-down after demotion so sockets close cleanly before re-entering standby.
		if !sleepCtx(ctx, s.cfg.AcquireInterval) {
			return nil
		}
	}
}

func (s *Supervisor) runAsLeader(parentCtx context.Context, initial LeaseRecord, runActive ActiveRunner) error {
	// 1. Before opening BoltDB, fetch the latest linearizable snapshot from hanzod:9182.
	if err := s.restoreBeforeBoot(parentCtx); err != nil {
		// Fail closed: release lease so a healthy peer can promote instead of booting stale.
		relCtx, cancel := context.WithTimeout(context.Background(), s.cfg.RPCTimeout)
		_ = Release(relCtx, s.leases, initial, s.now())
		cancel()
		return fmt.Errorf("restore snapshot before boot: %w", err)
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()

	var (
		heldMu      sync.Mutex
		held        = initial
		dbMu        sync.RWMutex
		activeDB    boltz.Db
		pubMu       sync.Mutex
		dirty       atomic.Bool
		lastSentSHA string
		fenced      atomic.Bool
		dbReadyAt   atomic.Int64
		unserved    atomic.Bool
	)
	// Trigger an initial snapshot push once DB is ready so fresh clusters publish immediately.
	dirty.Store(true)

	publishSnapshot := func(pubCtx context.Context, force bool) {
		pubMu.Lock()
		defer pubMu.Unlock()
		if fenced.Load() {
			return
		}
		if !force && !dirty.Load() {
			return
		}
		dbMu.RLock()
		db := activeDB
		dbMu.RUnlock()
		if db == nil {
			return
		}

		heldMu.Lock()
		epoch := held.Lease.Epoch
		heldMu.Unlock()

		raw, sumHex, rawBytes, err := CaptureSnapshot(db, epoch, s.cfg.NodeID, s.now())
		if err != nil {
			s.log.WithError(err).Warn("failed to capture online BoltDB snapshot")
			return
		}
		if !force && sumHex == lastSentSHA {
			dirty.Store(false)
			return
		}
		pctx, cancel := context.WithTimeout(pubCtx, s.cfg.RPCTimeout*3)
		err = s.snapshots.Put(pctx, s.cfg.SnapshotPath, raw)
		cancel()
		if err != nil {
			s.log.WithError(err).Warn("failed to push BoltDB snapshot to hanzod Quasar")
			return
		}
		lastSentSHA = sumHex
		dirty.Store(false)
		s.log.WithFields(logrus.Fields{
			"epoch":     epoch,
			"sha256":    sumHex[:12],
			"raw_bytes": rawBytes,
			"wire_len":  len(raw),
		}).Info("published BoltDB snapshot to hanzod Quasar")
	}

	// 2. Lease renew + snapshot sync goroutines.
	var bgWG sync.WaitGroup
	stopBG := make(chan struct{})

	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(s.cfg.RenewInterval)
		defer ticker.Stop()

		safetyMargin := s.cfg.LeaseTTL / 4
		if safetyMargin < time.Second {
			safetyMargin = time.Second
		}
		var sickSince time.Time

		for {
			select {
			case <-stopBG:
				return
			case <-leaderCtx.Done():
				return
			case <-ticker.C:
				if s.unservedTooLong(leaderCtx, dbReadyAt.Load(), &sickSince) {
					s.log.Error("local controller not serving; flushing final snapshot and handing the lease off")
					unserved.Store(true)
					flushed := make(chan struct{})
					go func() {
						defer close(flushed)
						fctx, cancel := context.WithTimeout(context.Background(), s.cfg.RPCTimeout*3)
						defer cancel()
						publishSnapshot(fctx, true)
					}()
					select {
					case <-flushed:
					case <-time.After(s.cfg.RPCTimeout * 3):
						s.log.Error("final snapshot flush did not finish; handing off with the last published snapshot")
					}
					cancelLeader()
					return
				}

				heldMu.Lock()
				cur := held
				heldMu.Unlock()

				rctx, cancel := context.WithTimeout(leaderCtx, s.cfg.RPCTimeout)
				next, err := Renew(rctx, s.leases, cur, s.cfg.LeaseTTL, s.now())
				cancel()
				if err == nil {
					heldMu.Lock()
					held = next
					heldMu.Unlock()
					continue
				}
				if errors.Is(err, ErrFenced) {
					s.log.WithError(err).Error("hanzod Quasar lease fenced; demoting controller immediately")
					fenced.Store(true)
					cancelLeader()
					return
				}
				// Transient network/hanzod error: fail closed if we approach lease expiry!
				remaining := cur.Lease.ExpiresAt.Sub(s.now())
				s.log.WithError(err).WithField("remaining", remaining.Round(time.Millisecond)).Warn("hanzod lease renew failed")
				if remaining <= safetyMargin {
					s.log.Error("hanzod lease safety margin exhausted; demoting controller fail-closed")
					fenced.Store(true)
					cancelLeader()
					return
				}
			}
		}
	}()

	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(s.cfg.SnapshotInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopBG:
				return
			case <-leaderCtx.Done():
				return
			case <-ticker.C:
				publishSnapshot(leaderCtx, false)
			}
		}
	}()

	// 3. Watch parentCtx (SIGTERM/SIGINT): flush final snapshot before cancelling controller!
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		select {
		case <-parentCtx.Done():
			s.log.Info("shutdown signal received; flushing final BoltDB snapshot to hanzod Quasar")
			flushCtx, cancel := context.WithTimeout(context.Background(), s.cfg.RPCTimeout*3)
			publishSnapshot(flushCtx, true)
			cancel()
			cancelLeader()
		case <-stopBG:
		case <-leaderCtx.Done():
		}
	}()

	// A demoted leader must stop serving before a peer can be promoted. If the
	// controller has not returned TTL/4 after leaderCtx ends, exit the process
	// rather than let two controllers serve one mesh.
	runDone := make(chan struct{})
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		select {
		case <-runDone:
			return
		case <-leaderCtx.Done():
		}
		grace := s.cfg.LeaseTTL / 4
		select {
		case <-runDone:
		case <-time.After(grace):
			s.log.WithField("grace", grace).Error("controller still running after demotion; exiting the process")
			s.exit(1)
		}
	}()

	// 4. Run ZT controller while holding the fenced lease.
	runErr := runActive(leaderCtx, func(db boltz.Db) {
		dbMu.Lock()
		activeDB = db
		dbMu.Unlock()
		dbReadyAt.Store(s.now().UnixNano())
		db.AddTxCompleteListener(func(_ boltz.MutateContext) {
			dirty.Store(true)
		})
		// Immediate initial publish so standbys have an up-to-date snapshot within seconds.
		go publishSnapshot(leaderCtx, false)
	})

	// Stop background loops and clean up.
	close(runDone)
	close(stopBG)
	cancelLeader()
	bgWG.Wait()

	// On graceful shutdown (not fenced), release lease immediately for <3s standby promotion.
	if !fenced.Load() {
		heldMu.Lock()
		cur := held
		heldMu.Unlock()
		relCtx, cancel := context.WithTimeout(context.Background(), s.cfg.RPCTimeout)
		if err := Release(relCtx, s.leases, cur, s.now()); err != nil {
			s.log.WithError(err).Warn("best-effort hanzod lease release failed")
		} else {
			s.log.WithField("epoch", cur.Lease.Epoch).Info("released hanzod Quasar controller lease cleanly")
		}
		cancel()
	}
	if unserved.Load() {
		return ErrUnserved
	}
	return runErr
}

// ErrUnserved ends a leader term whose controller stopped serving.
var ErrUnserved = errors.New("quasarha: local controller not serving")

// unservedTooLong runs the health check once the controller has had a lease TTL
// to start serving. It reports true when the check has failed continuously for
// half a lease TTL; the caller then demotes and releases the lease.
func (s *Supervisor) unservedTooLong(ctx context.Context, readyAt int64, sickSince *time.Time) bool {
	if s.healthy == nil || readyAt == 0 {
		return false
	}
	now := s.now()
	if now.Sub(time.Unix(0, readyAt)) < s.cfg.LeaseTTL {
		return false
	}
	hctx, cancel := context.WithTimeout(ctx, s.cfg.RPCTimeout)
	err := s.healthy(hctx)
	cancel()
	if err == nil {
		*sickSince = time.Time{}
		return false
	}
	if sickSince.IsZero() {
		*sickSince = now
	}
	s.log.WithError(err).WithField("since", sickSince.UTC()).Warn("local controller is not serving")
	if now.Sub(*sickSince) < s.cfg.LeaseTTL/2 {
		return false
	}
	s.log.Error("local controller not serving for half a lease TTL; releasing the lease")
	return true
}

func (s *Supervisor) restoreBeforeBoot(ctx context.Context) error {
	rctx, cancel := context.WithTimeout(ctx, s.cfg.RPCTimeout*3)
	raw, err := s.snapshots.Get(rctx, s.cfg.SnapshotPath)
	cancel()
	if err != nil {
		if errors.Is(err, ErrSnapshotNotFound) {
			s.log.Info("no prior Quasar snapshot found; bootstrapping from local BoltDB")
			return nil
		}
		return fmt.Errorf("read Quasar snapshot %s: %w", s.cfg.SnapshotPath, err)
	}
	if len(raw) == 0 {
		s.log.Info("empty Quasar snapshot znode; bootstrapping from local BoltDB")
		return nil
	}
	env, restored, err := RestoreSnapshot(raw, s.dbPath)
	if err != nil {
		return err
	}
	s.log.WithFields(logrus.Fields{
		"epoch":    env.Epoch,
		"owner":    env.Owner,
		"sha256":   env.SHA256[:min(12, len(env.SHA256))],
		"restored": restored,
	}).Info("verified hanzod Quasar BoltDB snapshot before controller boot")
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
