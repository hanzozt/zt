// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hanzozt/storage"
	"github.com/sirupsen/logrus"
)

const (
	snapshotBackoffInitial = 30 * time.Second
	snapshotBackoffMax     = 5 * time.Minute
)

// ActiveRunner starts the ZT controller under leaderCtx and invokes onDBReady
// as soon as storage.Db is initialized. It must shut down cleanly and return
// when leaderCtx is cancelled.
type ActiveRunner func(leaderCtx context.Context, onDBReady func(db storage.Db)) error

// Supervisor runs a native hanzod Quasar HA election + pure-binary ZAP ZapDB
// snapshot replication loop around the ZT controller (zero BoltDB, zero Raft,
// zero external sidecars, fail-closed).
type Supervisor struct {
	cfg       Config
	leases    LeaseStore
	snapshots SnapshotStore
	dbPath    string
	now       func() time.Time
	exit      func(code int)
	log       *logrus.Entry
}

// ErrSilent ends the term of a leader whose controller stopped answering.
var ErrSilent = errors.New("quasarha: controller does not answer")

// NewSupervisor creates a Supervisor wired directly to hanzod's `:9182` Pure-PQ
// mTLS 1.3 binary ZAP coordination port for both fenced leases and chunked
// ZapDB snapshot replication.
func NewSupervisor(cfg Config, dbPath string) (*Supervisor, error) {
	tlsCfg, err := LoadPurePQTLSConfig(cfg.QuasarTLSDir, cfg.QuasarServerName)
	if err != nil {
		return nil, err
	}
	if IsZAPLeaseEndpoints(cfg.Endpoints) {
		zapCfg := cfg
		if addrs := cfg.storeAddrs(); len(addrs) > 0 {
			zapCfg.Endpoints = addrs
		}
		zapClient, err := NewQuasarZAPLeaseClient(zapCfg, tlsCfg)
		if err != nil {
			return nil, err
		}
		return NewSupervisorWithStores(cfg, dbPath, zapClient, zapClient.AsSnapshotStore()), nil
	}

	leaseClient, err := NewHanzodLeaseClient(cfg)
	if err != nil {
		return nil, err
	}
	snapStore, err := NewQuasarBinarySnapshotStore(cfg.storeAddrs(), cfg.Service, cfg.NodeID, tlsCfg, cfg.RPCTimeout)
	if err != nil {
		return nil, err
	}
	return NewSupervisorWithStores(cfg, dbPath, leaseClient, snapStore), nil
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
	cfg.SnapshotMaxChunkBytes = clampChunkBytes(cfg.SnapshotMaxChunkBytes)
	if cfg.SnapshotChunkDelay < 0 {
		cfg.SnapshotChunkDelay = 0
	}
	if cfg.RPCTimeout <= 0 {
		cfg.RPCTimeout = DefaultRPCTimeout
	}
	if cfg.Silence <= 0 {
		cfg.Silence = DefaultSilence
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
// restores the latest verified ZapDB snapshot over pure binary ZAP, runs the ZT
// controller while renewing the lease and replicating committed ZapDB changes
// in bounded binary chunks, and fails closed immediately if fenced or quorum is lost.
func (s *Supervisor) Run(ctx context.Context, runActive ActiveRunner) error {
	s.log.WithFields(logrus.Fields{
		"endpoints":     s.cfg.Endpoints,
		"quasar_zap":    s.cfg.QuasarZAPAddr,
		"snapshot_path": s.cfg.SnapshotPath,
		"chunk_bytes":   s.cfg.SnapshotMaxChunkBytes,
		"ttl":           s.cfg.LeaseTTL.String(),
	}).Info("starting native hanzod Quasar HA supervisor (standby, pure binary ZAP + ZapDB)")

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
		// Brief cool-down after demotion so sockets close cleanly before re-entering standby.
		// A node whose controller fell silent stays out long enough for another to win.
		rest := s.cfg.AcquireInterval
		if errors.Is(err, ErrSilent) {
			rest = s.cfg.LeaseTTL
		}
		if !sleepCtx(ctx, rest) {
			return nil
		}
	}
}

func (s *Supervisor) runAsLeader(parentCtx context.Context, initial LeaseRecord, runActive ActiveRunner) error {
	// 1. Before opening ZapDB, fetch the latest linearizable binary snapshot from hanzod:9182.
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
		heldMu        sync.Mutex
		held          = initial
		dbMu          sync.RWMutex
		activeDB      storage.Db
		pubMu         sync.Mutex
		dirty         atomic.Bool
		hasLastSent   bool
		lastSentSHA   [32]byte
		nextSlot      uint8
		backoff       time.Duration
		nextAllowedAt time.Time
		fenced        atomic.Bool
		silent        atomic.Bool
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
		now := s.now()
		if !force && !nextAllowedAt.IsZero() && now.Before(nextAllowedAt) {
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

		payload, sum, rawBytes, err := CaptureSnapshot(db)
		if err != nil {
			s.log.WithError(err).Warn("failed to capture online ZapDB snapshot")
			return
		}
		if !force && hasLastSent && sum == lastSentSHA {
			dirty.Store(false)
			return
		}

		chunkDelay := s.cfg.SnapshotChunkDelay
		if force {
			chunkDelay = 0
		}
		pctx, cancel := context.WithTimeout(pubCtx, max(s.cfg.RPCTimeout*6, 30*time.Second))
		manifest, err := PublishSnapshot(
			pctx,
			s.snapshots,
			s.cfg.SnapshotPath,
			payload,
			sum,
			rawBytes,
			epoch,
			s.cfg.NodeID,
			nextSlot,
			s.cfg.SnapshotMaxChunkBytes,
			chunkDelay,
			now,
		)
		cancel()
		if err != nil {
			if backoff == 0 {
				backoff = snapshotBackoffInitial
			} else {
				backoff = min(backoff*2, snapshotBackoffMax)
			}
			nextAllowedAt = now.Add(backoff)
			s.log.WithError(err).WithField("backoff", backoff.String()).Warn("failed to push binary ZapDB snapshot to hanzod Quasar")
			return
		}
		hasLastSent = true
		lastSentSHA = sum
		nextSlot ^= 1
		backoff = 0
		nextAllowedAt = time.Time{}
		dirty.Store(false)
		s.log.WithFields(logrus.Fields{
			"epoch":         epoch,
			"sha256":        hex.EncodeToString(sum[:6]),
			"raw_bytes":     rawBytes,
			"zstd_bytes":    len(payload),
			"chunks":        manifest.ChunkCount,
			"slot":          manifest.Slot,
			"chunk_max_len": manifest.ChunkSize,
		}).Info("published pure-binary ZapDB snapshot to hanzod Quasar")
	}

	safetyMargin := max(s.cfg.LeaseTTL/4, time.Second)

	// 2. Lease renew + snapshot sync goroutines.
	var bgWG sync.WaitGroup
	stopBG := make(chan struct{})

	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		ticker := time.NewTicker(s.cfg.RenewInterval)
		defer ticker.Stop()

		for {
			select {
			case <-stopBG:
				return
			case <-leaderCtx.Done():
				return
			case <-ticker.C:
				heldMu.Lock()
				cur := held
				heldMu.Unlock()

				// a renew must return early enough to leave time to demote before expiry
				rctx, cancel := context.WithTimeout(leaderCtx, min(s.cfg.RPCTimeout, safetyMargin/2))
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
			s.log.Info("shutdown signal received; flushing final pure-binary ZapDB snapshot to hanzod Quasar")
			flushCtx, cancel := context.WithTimeout(context.Background(), s.cfg.RPCTimeout*3)
			publishSnapshot(flushCtx, true)
			cancel()
			cancelLeader()
		case <-stopBG:
		case <-leaderCtx.Done():
		}
	}()

	// 4. Give the lease up when the controller stops answering.
	if s.cfg.Probe != nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			if s.awaitSilence(leaderCtx) {
				s.log.WithField("silence", s.cfg.Silence.String()).Error("controller does not answer; giving up the lease")
				silent.Store(true)
				cancelLeader()
			}
		}()
	}

	// 5. A controller told to stop must be gone before its lease can expire. One
	// that will not stop takes the process with it, and the lease is left to expire.
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		<-leaderCtx.Done()
		grace := time.NewTimer(safetyMargin)
		defer grace.Stop()
		select {
		case <-stopBG:
		case <-grace.C:
			s.log.Error("controller does not stop; exiting so another node can lead")
			s.exit(1)
		}
	}()

	// 6. Run ZT controller while holding the fenced lease.
	runErr := runActive(leaderCtx, func(db storage.Db) {
		dbMu.Lock()
		activeDB = db
		dbMu.Unlock()
		db.AddTxCompleteListener(func(_ storage.MutateContext) {
			dirty.Store(true)
		})
		// Immediate initial publish so standbys have an up-to-date snapshot within seconds.
		go publishSnapshot(leaderCtx, false)
	})

	// Stop background loops and clean up.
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
	if silent.Load() {
		return ErrSilent
	}
	return runErr
}

// awaitSilence probes the controller every RenewInterval and reports true once
// it has gone Silence without an answer, or false when ctx ends first.
func (s *Supervisor) awaitSilence(ctx context.Context) bool {
	last := time.Now()
	for sleepCtx(ctx, s.cfg.RenewInterval) {
		pctx, cancel := context.WithTimeout(ctx, s.cfg.RPCTimeout)
		err := s.cfg.Probe(pctx)
		cancel()
		if err == nil {
			last = time.Now()
			continue
		}
		if ctx.Err() != nil {
			return false
		}
		s.log.WithError(err).WithField("silent_for", time.Since(last).Round(time.Millisecond)).Warn("controller did not answer probe")
		if time.Since(last) >= s.cfg.Silence {
			return true
		}
	}
	return false
}

func (s *Supervisor) restoreBeforeBoot(ctx context.Context) error {
	rctx, cancel := context.WithTimeout(ctx, max(s.cfg.RPCTimeout*6, 30*time.Second))
	manifest, restored, err := RestoreSnapshot(rctx, s.snapshots, s.cfg.SnapshotPath, s.dbPath)
	cancel()
	if err != nil {
		if errors.Is(err, ErrSnapshotNotFound) {
			s.log.Info("no prior pure-binary Quasar snapshot found; bootstrapping from local ZapDB")
			return nil
		}
		return fmt.Errorf("read Quasar snapshot %s: %w", s.cfg.SnapshotPath, err)
	}
	s.log.WithFields(logrus.Fields{
		"epoch":      manifest.Epoch,
		"owner":      manifest.Owner,
		"sha256":     manifest.SHA256Hex()[:12],
		"chunks":     manifest.ChunkCount,
		"raw_bytes":  manifest.RawBytes,
		"zstd_bytes": manifest.PayloadBytes,
		"restored":   restored,
	}).Info("verified hanzod Quasar pure-binary ZapDB snapshot before controller boot")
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
