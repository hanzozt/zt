// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const maxLeaseRespBytes = 256 * 1024

var (
	ErrQuorumLost = errors.New("quasarha: hanzod quorum lost (fail-closed)")
	ErrFenced     = errors.New("quasarha: lease fenced by newer epoch or owner")
)

// WriterLease is wire-compatible with hanzo.ai/ha/lease.WriterLease and
// hanzod's StateLedger (`/v1/cloud/state`).
type WriterLease struct {
	Key       string    `json:"key"`
	Node      string    `json:"node"`
	Addr      string    `json:"addr"`
	Epoch     uint64    `json:"epoch"`
	TTLSec    int       `json:"ttl_seconds,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// LeaseRecord pairs a WriterLease with its hanzod Quasar ModRevision.
type LeaseRecord struct {
	Lease  WriterLease
	ModRev int64
	Exists bool
}

// LeaseStore abstracts hanzod's atomic `/v1/ha/leases` CAS API.
type LeaseStore interface {
	Get(ctx context.Context, key string) (LeaseRecord, error)
	Create(ctx context.Context, key string, next WriterLease) (bool, LeaseRecord, error)
	CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next WriterLease) (bool, LeaseRecord, error)
}

// HanzodLeaseClient talks directly to hanzod's native `/v1/ha/leases` HTTP API.
type HanzodLeaseClient struct {
	endpoints []string
	service   string
	token     string
	tokenFile string
	timeout   time.Duration
	client    *http.Client

	mu  sync.Mutex
	idx int
}

// NewHanzodLeaseClient builds a native hanzod `/v1/ha/leases` client.
func NewHanzodLeaseClient(cfg Config) (*HanzodLeaseClient, error) {
	var eps []string
	for _, raw := range cfg.Endpoints {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		if !strings.Contains(ep, "://") {
			ep = "http://" + ep
		}
		ep = strings.TrimRight(ep, "/")
		ep = strings.TrimSuffix(ep, "/v1/ha/leases")
		ep = strings.TrimSuffix(ep, "/v1/ha")
		eps = append(eps, ep)
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("quasarha: at least one hanzod endpoint is required")
	}
	timeout := cfg.RPCTimeout
	if timeout <= 0 {
		timeout = DefaultRPCTimeout
	}
	svc := strings.TrimSpace(cfg.Service)
	if svc == "" {
		svc = DefaultService
	}
	return &HanzodLeaseClient{
		endpoints: eps,
		service:   svc,
		token:     strings.TrimSpace(cfg.Token),
		tokenFile: strings.TrimSpace(cfg.TokenFile),
		timeout:   timeout,
		client: &http.Client{
			Transport: &http.Transport{
				MaxIdleConns:        8,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     60 * time.Second,
			},
			Timeout: timeout,
		},
	}, nil
}

func (c *HanzodLeaseClient) bearer() (string, error) {
	if c.tokenFile != "" {
		raw, err := os.ReadFile(c.tokenFile)
		if err != nil {
			return "", fmt.Errorf("quasarha: read token file: %w", err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return c.token, nil
}

func (c *HanzodLeaseClient) orderedEndpoints() []string {
	c.mu.Lock()
	start := c.idx % len(c.endpoints)
	c.mu.Unlock()
	out := make([]string, len(c.endpoints))
	for i := range c.endpoints {
		out[i] = c.endpoints[(start+i)%len(c.endpoints)]
	}
	return out
}

func (c *HanzodLeaseClient) advanceEndpoint() {
	c.mu.Lock()
	c.idx = (c.idx + 1) % len(c.endpoints)
	c.mu.Unlock()
}

type hanzodLeaseResponse struct {
	OK     bool            `json:"ok"`
	Exists bool            `json:"exists"`
	ModRev int64           `json:"mod_rev"`
	Key    string          `json:"key"`
	Value  json.RawMessage `json:"value,omitempty"`
	Error  string          `json:"error,omitempty"`
}

func decodeLeaseRecord(resp hanzodLeaseResponse) (LeaseRecord, error) {
	if !resp.Exists || len(resp.Value) == 0 || string(resp.Value) == "null" {
		return LeaseRecord{Exists: false, ModRev: resp.ModRev}, nil
	}
	var wl WriterLease
	if err := json.Unmarshal(resp.Value, &wl); err != nil {
		return LeaseRecord{}, fmt.Errorf("quasarha: decode writer lease: %w", err)
	}
	return LeaseRecord{
		Lease:  wl,
		ModRev: resp.ModRev,
		Exists: true,
	}, nil
}

func (c *HanzodLeaseClient) doJSON(ctx context.Context, method, path string, payload any) (int, hanzodLeaseResponse, error) {
	var bodyBytes []byte
	if payload != nil {
		var err error
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return 0, hanzodLeaseResponse{}, err
		}
	}
	tok, err := c.bearer()
	if err != nil {
		return 0, hanzodLeaseResponse{}, err
	}

	var lastErr error
	for _, ep := range c.orderedEndpoints() {
		if ctx.Err() != nil {
			return 0, hanzodLeaseResponse{}, ctx.Err()
		}
		rctx, cancel := context.WithTimeout(ctx, c.timeout)
		var body io.Reader
		if bodyBytes != nil {
			body = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(rctx, method, ep+path, body)
		if err != nil {
			cancel()
			return 0, hanzodLeaseResponse{}, err
		}
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			c.advanceEndpoint()
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxLeaseRespBytes))
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			lastErr = readErr
			c.advanceEndpoint()
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("hanzod %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
			c.advanceEndpoint()
			continue
		}
		var parsed hanzodLeaseResponse
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &parsed)
		}
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusConflict {
			return resp.StatusCode, parsed, nil
		}
		return resp.StatusCode, parsed, fmt.Errorf("hanzod %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if lastErr == nil {
		lastErr = ErrQuorumLost
	}
	return 0, hanzodLeaseResponse{}, fmt.Errorf("%w: %v", ErrQuorumLost, lastErr)
}

func (c *HanzodLeaseClient) Get(ctx context.Context, key string) (LeaseRecord, error) {
	_, parsed, err := c.doJSON(ctx, http.MethodGet, "/v1/ha/leases?key="+url.QueryEscape(key), nil)
	if err != nil {
		return LeaseRecord{}, err
	}
	return decodeLeaseRecord(parsed)
}

func (c *HanzodLeaseClient) Create(ctx context.Context, key string, next WriterLease) (bool, LeaseRecord, error) {
	status, parsed, err := c.doJSON(ctx, http.MethodPost, "/v1/ha/leases/create", map[string]any{
		"key":     key,
		"service": c.service,
		"value":   next,
	})
	if err != nil {
		return false, LeaseRecord{}, err
	}
	rec, derr := decodeLeaseRecord(parsed)
	if derr != nil {
		return false, LeaseRecord{}, derr
	}
	return status == http.StatusOK && parsed.OK, rec, nil
}

func (c *HanzodLeaseClient) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next WriterLease) (bool, LeaseRecord, error) {
	status, parsed, err := c.doJSON(ctx, http.MethodPost, "/v1/ha/leases/cas", map[string]any{
		"key":              key,
		"service":          c.service,
		"expected_mod_rev": expectedModRev,
		"value":            next,
	})
	if err != nil {
		return false, LeaseRecord{}, err
	}
	rec, derr := decodeLeaseRecord(parsed)
	if derr != nil {
		return false, LeaseRecord{}, derr
	}
	return status == http.StatusOK && parsed.OK, rec, nil
}

// TryAcquire attempts to acquire or re-acquire the fenced leader lease once.
// Returns (record, true, nil) if this node now holds the active lease.
func TryAcquire(ctx context.Context, store LeaseStore, key, nodeID, nodeAddr string, ttl time.Duration, now time.Time) (LeaseRecord, bool, error) {
	cur, err := store.Get(ctx, key)
	if err != nil {
		return LeaseRecord{}, false, err
	}
	ttlSec := int(ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}

	if !cur.Exists {
		next := WriterLease{
			Key:       key,
			Node:      nodeID,
			Addr:      nodeAddr,
			Epoch:     1,
			TTLSec:    ttlSec,
			ExpiresAt: now.Add(ttl),
			UpdatedAt: now,
		}
		ok, rec, err := store.Create(ctx, key, next)
		if err != nil {
			return LeaseRecord{}, false, err
		}
		return rec, ok, nil
	}

	// Re-acquire our own lease (e.g. fast restart) or take over an expired lease.
	expired := !now.Before(cur.Lease.ExpiresAt)
	if cur.Lease.Node != nodeID && !expired {
		return cur, false, nil
	}

	nextEpoch := cur.Lease.Epoch + 1
	if nextEpoch == 0 {
		nextEpoch = 1
	}
	next := WriterLease{
		Key:       key,
		Node:      nodeID,
		Addr:      nodeAddr,
		Epoch:     nextEpoch,
		TTLSec:    ttlSec,
		ExpiresAt: now.Add(ttl),
		UpdatedAt: now,
	}
	ok, rec, err := store.CompareAndSwap(ctx, key, cur.ModRev, next)
	if err != nil {
		return LeaseRecord{}, false, err
	}
	return rec, ok, nil
}

// Renew extends an actively held lease at the same fencing epoch via atomic CAS.
func Renew(ctx context.Context, store LeaseStore, held LeaseRecord, ttl time.Duration, now time.Time) (LeaseRecord, error) {
	ttlSec := int(ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	next := held.Lease
	next.TTLSec = ttlSec
	next.ExpiresAt = now.Add(ttl)
	next.UpdatedAt = now

	ok, rec, err := store.CompareAndSwap(ctx, held.Lease.Key, held.ModRev, next)
	if err != nil {
		return LeaseRecord{}, err
	}
	if !ok {
		return rec, ErrFenced
	}
	return rec, nil
}

// Release expires an actively held lease immediately for fast graceful handoff.
func Release(ctx context.Context, store LeaseStore, held LeaseRecord, now time.Time) error {
	next := held.Lease
	next.ExpiresAt = now.Add(-1 * time.Second)
	next.UpdatedAt = now
	_, _, err := store.CompareAndSwap(ctx, held.Lease.Key, held.ModRev, next)
	return err
}
