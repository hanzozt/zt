// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Native hanzod Pure-PQ binary ZAP KV/lease opcodes (1-to-1 with daemon/src/ha/quasar_zap.rs).
const (
	zapOpLeaseGet        uint16 = 0x40
	zapOpLeaseGetResp    uint16 = 0x41
	zapOpLeaseCreate     uint16 = 0x42
	zapOpLeaseCreateResp uint16 = 0x43
	zapOpLeaseCAS        uint16 = 0x44
	zapOpLeaseCASResp    uint16 = 0x45

	zapLeaseErrOK          uint8 = 0
	zapLeaseErrConflict    uint8 = 1
	zapLeaseErrStaleEpoch  uint8 = 2
	zapLeaseErrInvalidKey  uint8 = 3
	zapLeaseErrUnavailable uint8 = 4
	zapLeaseErrMalformed   uint8 = 5
)

// IsZAPLeaseEndpoints reports whether any configured HA_ENDPOINTS entry targets
// hanzod native Pure-PQ binary ZAP listener (zap+pq://, zap+purepq://, zap://, or :9182).
func IsZAPLeaseEndpoints(endpoints []string) bool {
	for _, raw := range endpoints {
		ep := strings.ToLower(strings.TrimSpace(raw))
		if ep == "" {
			continue
		}
		if strings.HasPrefix(ep, "zap+pq://") || strings.HasPrefix(ep, "zap+purepq://") || strings.HasPrefix(ep, "zap://") {
			return true
		}
		if !strings.Contains(ep, "://") {
			if _, port, err := net.SplitHostPort(ep); err == nil && port == "9182" {
				return true
			}
		}
	}
	return false
}

func normalizeZAPLeaseEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	for _, pfx := range []string{"zap+purepq://", "zap+pq://", "zap://", "https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(ep), pfx) {
			ep = ep[len(pfx):]
			break
		}
	}
	if i := strings.IndexByte(ep, '/'); i >= 0 {
		ep = ep[:i]
	}
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return net.JoinHostPort(ep, "9182")
	}
	if port == "9183" {
		port = "9182"
	}
	return net.JoinHostPort(host, port)
}

// QuasarZAPLeaseClient implements LeaseStore and raw binary SnapshotStore directly
// over hanzod Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65/87) binary ZAP port (:9182)
// with automatic multi-endpoint failover across Quasar nodes (zero HTTP, zero JSON
// Keeper framing, zero base64).
type QuasarZAPLeaseClient struct {
	endpoints []string
	service   string
	nodeID    string
	tlsConfig *tls.Config
	timeout   time.Duration

	mu     sync.Mutex
	idx    int
	corrID atomic.Uint32

	connMu   sync.Mutex
	conn     net.Conn
	connAddr string

	revMu   sync.Mutex
	modRevs map[string]int64
}

// NewQuasarZAPLeaseClient creates a native binary Pure-PQ ZAP client for leases
// and pure-binary snapshot storage.
func NewQuasarZAPLeaseClient(cfg Config, tlsCfg *tls.Config) (*QuasarZAPLeaseClient, error) {
	if tlsCfg == nil {
		return nil, fmt.Errorf("%w: nil TLS config for ZAP client", ErrPurePQRequired)
	}
	var eps []string
	for _, raw := range cfg.Endpoints {
		if ep := normalizeZAPLeaseEndpoint(raw); ep != "" {
			eps = append(eps, ep)
		}
	}
	if len(eps) == 0 && strings.TrimSpace(cfg.QuasarZAPAddr) != "" {
		eps = []string{normalizeZAPLeaseEndpoint(cfg.QuasarZAPAddr)}
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("quasarha: at least one ZAP endpoint is required")
	}
	svc := strings.TrimSpace(cfg.Service)
	if svc == "" {
		svc = DefaultService
	}
	nodeID := strings.TrimSpace(cfg.NodeID)
	if nodeID == "" {
		nodeID = "zt-controller"
	} else {
		nodeID = "zt-zap-" + nodeID
	}
	timeout := cfg.RPCTimeout
	if timeout <= 0 {
		timeout = DefaultRPCTimeout
	}
	return &QuasarZAPLeaseClient{
		endpoints: eps,
		service:   svc,
		nodeID:    nodeID,
		tlsConfig: tlsCfg,
		timeout:   timeout,
		modRevs:   make(map[string]int64),
	}, nil
}

// NewQuasarBinarySnapshotStore builds a pure-binary ZAP SnapshotStore targeting addrs.
func NewQuasarBinarySnapshotStore(addrs []string, service, nodeID string, tlsCfg *tls.Config, timeout time.Duration) (SnapshotStore, error) {
	cli, err := NewQuasarZAPLeaseClient(Config{
		Endpoints:  addrs,
		Service:    service,
		NodeID:     nodeID,
		RPCTimeout: timeout,
	}, tlsCfg)
	if err != nil {
		return nil, err
	}
	return cli.AsSnapshotStore(), nil
}

// AsSnapshotStore returns a SnapshotStore backed by this client's pooled
// Pure-PQ binary ZAP (0x40..0x45) transport.
func (c *QuasarZAPLeaseClient) AsSnapshotStore() SnapshotStore {
	return zapBinarySnapshotStore{c: c}
}

type zapBinarySnapshotStore struct {
	c *QuasarZAPLeaseClient
}

func (s zapBinarySnapshotStore) Get(ctx context.Context, path string) ([]byte, error) {
	return s.c.GetRaw(ctx, path)
}

func (s zapBinarySnapshotStore) Put(ctx context.Context, path string, data []byte) error {
	return s.c.PutRaw(ctx, path, data)
}

func (c *QuasarZAPLeaseClient) orderedEndpoints() []string {
	c.mu.Lock()
	start := c.idx % len(c.endpoints)
	c.mu.Unlock()
	out := make([]string, len(c.endpoints))
	for i := range c.endpoints {
		out[i] = c.endpoints[(start+i)%len(c.endpoints)]
	}
	return out
}

func (c *QuasarZAPLeaseClient) advanceEndpoint() {
	c.mu.Lock()
	c.idx = (c.idx + 1) % len(c.endpoints)
	c.mu.Unlock()
}

type zapLeaseWireResp struct {
	OK      bool
	Exists  bool
	ErrCode uint8
	ModRev  int64
	Value   []byte
	Err     string
}

func (c *QuasarZAPLeaseClient) doRPC(ctx context.Context, reqOp, expectedRespOp uint16, payload []byte) (zapLeaseWireResp, error) {
	var lastErr error
	for _, addr := range c.orderedEndpoints() {
		if ctx.Err() != nil {
			return zapLeaseWireResp{}, ctx.Err()
		}
		resp, err := c.doSingle(ctx, addr, reqOp, expectedRespOp, payload)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", addr, err)
			c.advanceEndpoint()
			continue
		}
		if !resp.OK && resp.ErrCode == zapLeaseErrUnavailable {
			lastErr = fmt.Errorf("%s: unavailable: %s", addr, resp.Err)
			c.advanceEndpoint()
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = ErrQuorumLost
	}
	return zapLeaseWireResp{}, fmt.Errorf("%w: %v", ErrQuorumLost, lastErr)
}

func (c *QuasarZAPLeaseClient) closeConnLocked() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.connAddr = ""
	}
}

// Close closes any cached persistent Pure-PQ ZAP connection.
func (c *QuasarZAPLeaseClient) Close() error {
	c.connMu.Lock()
	c.closeConnLocked()
	c.connMu.Unlock()
	return nil
}

func (c *QuasarZAPLeaseClient) dialConnLocked(ctx context.Context, addr string) (net.Conn, error) {
	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: c.timeout, KeepAlive: 30 * time.Second},
		Config:    c.tlsConfig.Clone(),
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial Pure-PQ ZAP: %w", err)
	}
	_ = conn.SetDeadline(deadline)
	if err := writeLEFrame(conn, encodeZAPNodeIDHandshake(c.nodeID)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write ZAP handshake: %w", err)
	}
	peerHS, err := readLEFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read ZAP handshake: %w", err)
	}
	if _, ok := decodeZAPNodeIDHandshake(peerHS); !ok {
		_ = conn.Close()
		return nil, errors.New("invalid ZAP peer handshake")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (c *QuasarZAPLeaseClient) exchangeLocked(ctx context.Context, conn net.Conn, reqOp, expectedRespOp uint16, payload []byte) (zapLeaseWireResp, error) {
	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	corrID := c.corrID.Add(1)
	frame := wrapZAPCorrelated(corrID, zapReqFlagReq, encodeZAPRaw(reqOp, payload))
	if err := writeLEFrame(conn, frame); err != nil {
		return zapLeaseWireResp{}, fmt.Errorf("write ZAP req 0x%x: %w", reqOp, err)
	}
	for {
		raw, err := readLEFrame(conn)
		if err != nil {
			return zapLeaseWireResp{}, fmt.Errorf("read ZAP resp: %w", err)
		}
		gotCorr, flag, inner, ok := unwrapZAPCorrelated(raw)
		if !ok || flag != zapReqFlagResp || gotCorr != corrID {
			continue
		}
		op, rpay, ok := decodeZAPRaw(inner)
		if !ok {
			return zapLeaseWireResp{}, errors.New("malformed ZAP frame")
		}
		if op != expectedRespOp {
			return zapLeaseWireResp{}, fmt.Errorf("unexpected ZAP resp op 0x%x (want 0x%x)", op, expectedRespOp)
		}
		parsed, ok := decodeZAPLeaseResp(rpay)
		if !ok {
			return zapLeaseWireResp{}, errors.New("malformed binary ZAP response")
		}
		return parsed, nil
	}
}

func (c *QuasarZAPLeaseClient) doSingle(ctx context.Context, addr string, reqOp, expectedRespOp uint16, payload []byte) (zapLeaseWireResp, error) {
	c.connMu.Lock()
	defer c.connMu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		reused := false
		if c.conn == nil || c.connAddr != addr {
			c.closeConnLocked()
			conn, err := c.dialConnLocked(ctx, addr)
			if err != nil {
				return zapLeaseWireResp{}, err
			}
			c.conn = conn
			c.connAddr = addr
		} else {
			reused = true
		}
		resp, err := c.exchangeLocked(ctx, c.conn, reqOp, expectedRespOp, payload)
		if err == nil {
			return resp, nil
		}
		c.closeConnLocked()
		if !reused || ctx.Err() != nil {
			return zapLeaseWireResp{}, err
		}
	}
	return zapLeaseWireResp{}, errors.New("zap rpc failed after reconnect")
}

// GetRaw reads raw binary bytes at key via pure binary ZAP 0x40 (zero JSON/base64).
func (c *QuasarZAPLeaseClient) GetRaw(ctx context.Context, key string) ([]byte, error) {
	resp, err := c.doRPC(ctx, zapOpLeaseGet, zapOpLeaseGetResp, encodeZAPLeaseGetReq(key))
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, fmt.Errorf("quasarha: zap get %s failed (code=%d): %s", key, resp.ErrCode, resp.Err)
	}
	if !resp.Exists || len(resp.Value) == 0 {
		return nil, ErrSnapshotNotFound
	}
	c.setCachedModRev(key, resp.ModRev)
	return resp.Value, nil
}

// PutRaw writes raw binary bytes at key via pure binary ZAP 0x42/0x44 (zero JSON/base64).
// Uses cached mod_rev for 1-RPC steady-state overwrites and reconciles automatically on conflict.
func (c *QuasarZAPLeaseClient) PutRaw(ctx context.Context, key string, data []byte) error {
	expectedRev := c.getCachedModRev(key)
	for attempt := 0; attempt < 4; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var (
			resp zapLeaseWireResp
			err  error
		)
		if expectedRev > 0 {
			resp, err = c.doRPC(ctx, zapOpLeaseCAS, zapOpLeaseCASResp, encodeZAPLeaseCASReq(key, expectedRev, c.service, data))
		} else {
			resp, err = c.doRPC(ctx, zapOpLeaseCreate, zapOpLeaseCreateResp, encodeZAPLeaseCreateReq(key, c.service, data))
		}
		if err != nil {
			return err
		}
		if resp.OK {
			c.setCachedModRev(key, resp.ModRev)
			return nil
		}
		if resp.ErrCode == zapLeaseErrConflict {
			if resp.Exists {
				expectedRev = resp.ModRev
				c.setCachedModRev(key, resp.ModRev)
			} else {
				expectedRev = 0
				c.setCachedModRev(key, 0)
			}
			continue
		}
		return fmt.Errorf("quasarha: zap put %s failed (code=%d): %s", key, resp.ErrCode, resp.Err)
	}
	return fmt.Errorf("quasarha: zap put %s conflict retries exhausted", key)
}

func (c *QuasarZAPLeaseClient) getCachedModRev(key string) int64 {
	c.revMu.Lock()
	rev := c.modRevs[key]
	c.revMu.Unlock()
	return rev
}

func (c *QuasarZAPLeaseClient) setCachedModRev(key string, rev int64) {
	c.revMu.Lock()
	if rev <= 0 {
		delete(c.modRevs, key)
	} else {
		c.modRevs[key] = rev
	}
	c.revMu.Unlock()
}

func decodeZAPLeaseRecord(resp zapLeaseWireResp) (LeaseRecord, error) {
	if !resp.Exists || len(resp.Value) == 0 {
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

func (c *QuasarZAPLeaseClient) Get(ctx context.Context, key string) (LeaseRecord, error) {
	resp, err := c.doRPC(ctx, zapOpLeaseGet, zapOpLeaseGetResp, encodeZAPLeaseGetReq(key))
	if err != nil {
		return LeaseRecord{}, err
	}
	if !resp.OK {
		return LeaseRecord{}, fmt.Errorf("quasarha: zap lease get %s failed (code=%d): %s", key, resp.ErrCode, resp.Err)
	}
	return decodeZAPLeaseRecord(resp)
}

func (c *QuasarZAPLeaseClient) Create(ctx context.Context, key string, next WriterLease) (bool, LeaseRecord, error) {
	val, err := json.Marshal(next)
	if err != nil {
		return false, LeaseRecord{}, err
	}
	resp, err := c.doRPC(ctx, zapOpLeaseCreate, zapOpLeaseCreateResp, encodeZAPLeaseCreateReq(key, c.service, val))
	if err != nil {
		return false, LeaseRecord{}, err
	}
	rec, derr := decodeZAPLeaseRecord(resp)
	if resp.OK {
		return true, rec, derr
	}
	if resp.ErrCode == zapLeaseErrConflict {
		return false, rec, derr
	}
	return false, LeaseRecord{}, fmt.Errorf("quasarha: zap lease create %s failed (code=%d): %s", key, resp.ErrCode, resp.Err)
}

func (c *QuasarZAPLeaseClient) CompareAndSwap(ctx context.Context, key string, expectedModRev int64, next WriterLease) (bool, LeaseRecord, error) {
	val, err := json.Marshal(next)
	if err != nil {
		return false, LeaseRecord{}, err
	}
	resp, err := c.doRPC(ctx, zapOpLeaseCAS, zapOpLeaseCASResp, encodeZAPLeaseCASReq(key, expectedModRev, c.service, val))
	if err != nil {
		return false, LeaseRecord{}, err
	}
	rec, derr := decodeZAPLeaseRecord(resp)
	if resp.OK {
		return true, rec, derr
	}
	if resp.ErrCode == zapLeaseErrConflict || resp.ErrCode == zapLeaseErrStaleEpoch {
		return false, rec, derr
	}
	return false, LeaseRecord{}, fmt.Errorf("quasarha: zap lease cas %s failed (code=%d): %s", key, resp.ErrCode, resp.Err)
}

func encodeZAPLeaseGetReq(key string) []byte {
	out := make([]byte, 2+len(key))
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(key)))
	copy(out[2:], key)
	return out
}

func encodeZAPLeaseCreateReq(key, service string, value []byte) []byte {
	out := make([]byte, 2+len(key)+2+len(service)+4+len(value))
	pos := 0
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(key)))
	pos += 2
	copy(out[pos:], key)
	pos += len(key)
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(service)))
	pos += 2
	copy(out[pos:], service)
	pos += len(service)
	binary.LittleEndian.PutUint32(out[pos:pos+4], uint32(len(value)))
	pos += 4
	copy(out[pos:], value)
	return out
}

func encodeZAPLeaseCASReq(key string, expectedModRev int64, service string, value []byte) []byte {
	out := make([]byte, 2+len(key)+8+2+len(service)+4+len(value))
	pos := 0
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(key)))
	pos += 2
	copy(out[pos:], key)
	pos += len(key)
	binary.LittleEndian.PutUint64(out[pos:pos+8], uint64(expectedModRev))
	pos += 8
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(service)))
	pos += 2
	copy(out[pos:], service)
	pos += len(service)
	binary.LittleEndian.PutUint32(out[pos:pos+4], uint32(len(value)))
	pos += 4
	copy(out[pos:], value)
	return out
}

func decodeZAPLeaseResp(raw []byte) (zapLeaseWireResp, bool) {
	if len(raw) < 15 {
		return zapLeaseWireResp{}, false
	}
	okVal := raw[0] != 0
	exists := raw[1] != 0
	errCode := raw[2]
	modRev := int64(binary.LittleEndian.Uint64(raw[3:11]))
	vlen := int(binary.LittleEndian.Uint32(raw[11:15]))
	pos := 15
	if vlen < 0 || len(raw) < pos+vlen+2 {
		return zapLeaseWireResp{}, false
	}
	val := make([]byte, vlen)
	copy(val, raw[pos:pos+vlen])
	pos += vlen
	elen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+elen {
		return zapLeaseWireResp{}, false
	}
	return zapLeaseWireResp{
		OK:      okVal,
		Exists:  exists,
		ErrCode: errCode,
		ModRev:  modRev,
		Value:   val,
		Err:     string(raw[pos : pos+elen]),
	}, true
}
