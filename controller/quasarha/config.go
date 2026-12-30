// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

// Package quasarha integrates the Hanzo ZT controller natively with hanzod's
// Quasar HA control plane:
//   - Fenced leader election via hanzod Pure-PQ binary ZAP (0x40..0x45 on :9182)
//   - Linearizable, chunked pure-binary ZapDB snapshot replication (HZQ2 + zstd)
//     over hanzod's Pure-PQ mTLS 1.3 (ML-KEM-1024 + FIPS 204 ML-DSA-65) ZAP port
//   - Fail-closed demotion on lease fencing or quorum loss (zero BoltDB, zero
//     JSON/base64 snapshot framing, zero Raft, zero external sidecars).
package quasarha

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultLeaseKey         = "/hanzo/ha/zt/controller"
	DefaultService          = "zt"
	DefaultSnapshotPath     = "/hanzo/ha/zt/snapshot"
	DefaultQuasarZAPAddr    = "127.0.0.1:9182"
	DefaultQuasarTLSDir     = "/etc/hanzo/pq-zap-tls"
	DefaultQuasarServerName = "hanzo-pq-zap.internal"

	DefaultLeaseTTL           = 30 * time.Second
	DefaultRenewInterval      = 6 * time.Second
	DefaultAcquireInterval    = 1 * time.Second
	DefaultSnapshotInterval   = 2 * time.Minute
	DefaultSnapshotChunkBytes = 128 * 1024
	DefaultSnapshotChunkDelay = 50 * time.Millisecond
	DefaultRPCTimeout         = 8 * time.Second
	DefaultSilence            = 2 * time.Minute

	minSnapshotChunkBytes = 16 * 1024
	maxSnapshotChunkBytes = 256 * 1024
)

// Config configures native hanzod Quasar HA for the ZT controller.
type Config struct {
	Endpoints             []string
	Token                 string
	TokenFile             string
	LeaseKey              string
	Service               string
	NodeID                string
	NodeAddr              string
	QuasarZAPAddr         string
	QuasarTLSDir          string
	QuasarServerName      string
	SnapshotPath          string
	LeaseTTL              time.Duration
	RenewInterval         time.Duration
	AcquireInterval       time.Duration
	SnapshotInterval      time.Duration
	SnapshotMaxChunkBytes int
	SnapshotChunkDelay    time.Duration
	RPCTimeout            time.Duration

	// Probe reports whether the controller on this node answers. A leader whose
	// controller fails it for Silence, counted from winning the lease or from its
	// last answer, gives the lease up. Without a Probe nothing is checked.
	Probe   func(ctx context.Context) error
	Silence time.Duration
}

// Enabled reports whether native hanzod Quasar HA is configured via HA_ENDPOINTS.
func Enabled() bool {
	return strings.TrimSpace(os.Getenv("HA_ENDPOINTS")) != ""
}

// ConfigFromEnv parses native hanzod Quasar HA settings from the process environment.
func ConfigFromEnv() (Config, error) {
	rawEps := strings.TrimSpace(os.Getenv("HA_ENDPOINTS"))
	if rawEps == "" {
		return Config{}, fmt.Errorf("quasarha: HA_ENDPOINTS is required")
	}
	var eps []string
	for _, ep := range strings.Split(rawEps, ",") {
		if ep = strings.TrimSpace(ep); ep != "" {
			eps = append(eps, ep)
		}
	}
	if len(eps) == 0 {
		return Config{}, fmt.Errorf("quasarha: HA_ENDPOINTS contains no valid endpoints")
	}

	nodeID := strings.TrimSpace(os.Getenv("HA_NODE_ID"))
	if nodeID == "" {
		nodeID = strings.TrimSpace(os.Getenv("NODE_NAME"))
	}
	if nodeID == "" {
		if h, err := os.Hostname(); err == nil {
			nodeID = strings.TrimSpace(h)
		}
	}
	if nodeID == "" {
		return Config{}, fmt.Errorf("quasarha: unable to determine node identity (set HA_NODE_ID or NODE_NAME)")
	}

	nodeAddr := strings.TrimSpace(os.Getenv("HA_NODE_ADDR"))
	if nodeAddr == "" {
		nodeAddr = strings.TrimSpace(os.Getenv("ZT_CTRL_ADVERTISED_ADDRESS"))
	}
	if nodeAddr == "" {
		nodeAddr = nodeID
	}

	cfg := Config{
		Endpoints:             eps,
		Token:                 strings.TrimSpace(os.Getenv("HA_TOKEN")),
		TokenFile:             strings.TrimSpace(os.Getenv("HA_TOKEN_FILE")),
		LeaseKey:              envOrDefault("HA_LEASE_KEY", DefaultLeaseKey),
		Service:               envOrDefault("HA_SERVICE", DefaultService),
		NodeID:                nodeID,
		NodeAddr:              nodeAddr,
		QuasarZAPAddr:         envOrDefault("HA_QUASAR_ZAP_ADDR", DefaultQuasarZAPAddr),
		QuasarTLSDir:          envOrDefault("HA_QUASAR_TLS_DIR", DefaultQuasarTLSDir),
		QuasarServerName:      envOrDefault("HA_QUASAR_TLS_SERVER_NAME", DefaultQuasarServerName),
		SnapshotPath:          envOrDefault("HA_SNAPSHOT_PATH", DefaultSnapshotPath),
		LeaseTTL:              envDurationOrDefault("HA_LEASE_TTL", DefaultLeaseTTL),
		RenewInterval:         envDurationOrDefault("HA_RENEW_INTERVAL", DefaultRenewInterval),
		AcquireInterval:       envDurationOrDefault("HA_ACQUIRE_INTERVAL", DefaultAcquireInterval),
		SnapshotInterval:      envDurationOrDefault("HA_SNAPSHOT_INTERVAL", DefaultSnapshotInterval),
		SnapshotMaxChunkBytes: clampChunkBytes(envIntOrDefault("HA_SNAPSHOT_CHUNK_BYTES", DefaultSnapshotChunkBytes)),
		SnapshotChunkDelay:    envDurationOrDefault("HA_SNAPSHOT_CHUNK_DELAY", DefaultSnapshotChunkDelay),
		RPCTimeout:            envDurationOrDefault("HA_RPC_TIMEOUT", DefaultRPCTimeout),
		Silence:               envDurationOrDefault("HA_SILENCE", DefaultSilence),
	}

	if cfg.RenewInterval >= cfg.LeaseTTL {
		cfg.RenewInterval = cfg.LeaseTTL / 3
	}
	if cfg.RenewInterval < 500*time.Millisecond {
		cfg.RenewInterval = 500 * time.Millisecond
	}
	return cfg, nil
}

// storeAddrs lists where the binary ZAP store is reached: this node's own hanzod,
// then the members that answer for the lease.
func (c Config) storeAddrs() []string {
	var raw []string
	if strings.TrimSpace(c.QuasarZAPAddr) != "" {
		raw = append(raw, c.QuasarZAPAddr)
	}
	if IsZAPLeaseEndpoints(c.Endpoints) {
		raw = append(raw, c.Endpoints...)
	}
	var addrs []string
	for _, r := range raw {
		if addr := normalizeZAPLeaseEndpoint(r); addr != "" && !slices.Contains(addrs, addr) {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

func clampChunkBytes(n int) int {
	if n <= 0 {
		return DefaultSnapshotChunkBytes
	}
	if n < minSnapshotChunkBytes {
		return minSnapshotChunkBytes
	}
	if n > maxSnapshotChunkBytes {
		return maxSnapshotChunkBytes
	}
	return n
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envDurationOrDefault(key string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func envIntOrDefault(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return def
	}
	return n
}
