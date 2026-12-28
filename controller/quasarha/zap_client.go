// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Native hanzod Pure-PQ ZAP Quasar wire constants (1-to-1 with daemon/src/ha/quasar_zap.rs).
const (
	zapOpClientApplyBatch       uint16 = 0x39
	zapOpClientReadLinearizable uint16 = 0x3A
	zapOpClientWatchEvent       uint16 = 0x3C
	zapOpClientApplyReply       uint16 = 0x3D

	zapWireVersion2      uint16 = 2
	zapHeaderSize               = 16
	zapMaxNodeIDLen             = 60
	zapCorrelatedHdrSize        = 8
	zapReqFlagReq        uint32 = 1
	zapReqFlagResp       uint32 = 2
	zapMaxFrameSize             = 64 * 1024 * 1024

	// KeeperAdapter operation codes (daemon/src/ha/quasar_zap.rs).
	opGet               int32 = 4
	opSet               int32 = 5
	opMulti             int32 = 14
	opCreateIfNotExists int32 = 502
	zkOK                int32 = 0
	zkNoNode            int32 = -101
	mutKindRequest      uint8 = 1
)

var (
	ErrSnapshotNotFound = errors.New("quasarha: snapshot znode not found")
	ErrPurePQRequired   = errors.New("quasarha: Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65) required")
)

// SnapshotStore abstracts linearizable read/write of ZT controller snapshots in
// hanzod's Quasar BFT finalized log.
type SnapshotStore interface {
	Get(ctx context.Context, path string) ([]byte, error)
	Put(ctx context.Context, path string, data []byte) error
}

// QuasarZAPClient speaks hanzod's native Pure-PQ mTLS 1.3 ZAP Quasar protocol (:9182).
// Any member answers for the whole store, so it uses the first address that
// completes a handshake.
type QuasarZAPClient struct {
	addrs     []string
	nodeID    string
	tlsConfig *tls.Config
	timeout   time.Duration

	mu      sync.Mutex
	nextReq atomic.Uint64
	corrID  atomic.Uint32
}

// LoadPurePQTLSConfig loads a fail-closed Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65)
// client TLS config from tlsDir ({ca.crt, tls.crt, tls.key}).
func LoadPurePQTLSConfig(tlsDir, serverName string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	if err != nil {
		return nil, fmt.Errorf("quasarha: read ca.crt: %w", err)
	}
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(tlsDir, "tls.crt"),
		filepath.Join(tlsDir, "tls.key"),
	)
	if err != nil {
		return nil, fmt.Errorf("quasarha: load Pure-PQ client cert/key: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("quasarha: no valid CA certificates in %s", filepath.Join(tlsDir, "ca.crt"))
	}
	return BuildPurePQTLSConfig(cert, roots, serverName), nil
}

// BuildPurePQTLSConfig constructs a fail-closed Pure-PQ mTLS 1.3 client TLS config.
func BuildPurePQTLSConfig(cert tls.Certificate, roots *x509.CertPool, serverName string) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		Certificates:           []tls.Certificate{cert},
		RootCAs:                roots,
		ServerName:             serverName,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.Version != tls.VersionTLS13 {
				return fmt.Errorf("%w: negotiated TLS 0x%x", ErrPurePQRequired, cs.Version)
			}
			if cs.CurveID != tls.MLKEM1024 {
				return fmt.Errorf("%w: negotiated group %v", ErrPurePQRequired, cs.CurveID)
			}
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("%w: peer presented no certificates", ErrPurePQRequired)
			}
			return verifyPurePQLeaf(cs.PeerCertificates[0])
		},
	}
}

func verifyPurePQLeaf(cert *x509.Certificate) error {
	if cert.PublicKeyAlgorithm != x509.MLDSA {
		return fmt.Errorf("%w: peer key algorithm %s", ErrPurePQRequired, cert.PublicKeyAlgorithm)
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || pub == nil || (pub.Parameters() != mldsa.MLDSA65() && pub.Parameters() != mldsa.MLDSA87()) {
		return fmt.Errorf("%w: unsupported peer ML-DSA parameters", ErrPurePQRequired)
	}
	return nil
}

// NewQuasarZAPClient constructs a native hanzod Pure-PQ ZAP Quasar client that
// tries addrs in order.
func NewQuasarZAPClient(addrs []string, nodeID string, tlsCfg *tls.Config, timeout time.Duration) (*QuasarZAPClient, error) {
	if len(addrs) == 0 {
		return nil, fmt.Errorf("quasarha: Quasar ZAP address is required")
	}
	if tlsCfg == nil {
		return nil, fmt.Errorf("%w: nil TLS config", ErrPurePQRequired)
	}
	if timeout <= 0 {
		timeout = DefaultRPCTimeout
	}
	if nodeID == "" {
		nodeID = "zt-controller"
	}
	return &QuasarZAPClient{
		addrs:     addrs,
		nodeID:    nodeID,
		tlsConfig: tlsCfg,
		timeout:   timeout,
	}, nil
}

type wireKeeperReq struct {
	XID         int64           `json:"xid,omitempty"`
	Op          int32           `json:"op"`
	Path        string          `json:"path,omitempty"`
	Data        *string         `json:"data,omitempty"`
	Flags       int32           `json:"flags,omitempty"`
	Version     int32           `json:"version,omitempty"`
	SubRequests []wireKeeperReq `json:"sub_requests,omitempty"`
}

type wireMutation struct {
	Kind    uint8          `json:"kind"`
	Request *wireKeeperReq `json:"request,omitempty"`
}

type wireKeeperResp struct {
	XID         int64            `json:"XID"`
	Zxid        int64            `json:"Zxid"`
	Err         int32            `json:"Err"`
	Op          int32            `json:"Op"`
	Data        *string          `json:"Data"`
	SubResps    []wireKeeperResp `json:"SubResps"`
	MultiFailed bool             `json:"MultiFailed"`
}

// Get executes a linearizable read (0x3A) of znode path from hanzod:9182.
func (c *QuasarZAPClient) Get(ctx context.Context, path string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	conn, err := c.dialAndHandshake(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	query, err := json.Marshal(wireKeeperReq{
		XID:  1,
		Op:   opGet,
		Path: path,
	})
	if err != nil {
		return nil, err
	}
	corrID := c.corrID.Add(1)
	zapMsg := encodeZAPRaw(zapOpClientReadLinearizable, query)
	frame := wrapZAPCorrelated(corrID, zapReqFlagReq, zapMsg)
	if err := writeLEFrame(conn, frame); err != nil {
		return nil, fmt.Errorf("quasarha: send read query: %w", err)
	}

	for {
		raw, err := readLEFrame(conn)
		if err != nil {
			return nil, fmt.Errorf("quasarha: read linearizable response: %w", err)
		}
		gotCorr, flag, inner, ok := unwrapZAPCorrelated(raw)
		if !ok || flag != zapReqFlagResp || gotCorr != corrID {
			continue
		}
		op, payload, ok := decodeZAPRaw(inner)
		if !ok || op != zapOpClientReadLinearizable {
			return nil, fmt.Errorf("quasarha: unexpected read response op 0x%x", op)
		}
		readResp, err := decodeQuasarReadResp(payload)
		if err != nil {
			return nil, err
		}
		if !readResp.ok {
			return nil, fmt.Errorf("quasarha: linearizable read failed: %s", readResp.err)
		}
		var kresp wireKeeperResp
		if err := json.Unmarshal(readResp.data, &kresp); err != nil {
			return nil, fmt.Errorf("quasarha: decode keeper read response: %w", err)
		}
		if kresp.Err == zkNoNode {
			return nil, ErrSnapshotNotFound
		}
		if kresp.Err != zkOK {
			return nil, fmt.Errorf("quasarha: keeper read %s error code %d", path, kresp.Err)
		}
		if kresp.Data == nil || *kresp.Data == "" {
			return nil, nil
		}
		return base64.StdEncoding.DecodeString(*kresp.Data)
	}
}

// Put atomically ensures parent znodes exist and writes data to path via a
// single OP_MULTI ApplyBatch (0x39 -> 0x3D) finalized through hanzod Quasar BFT.
func (c *QuasarZAPClient) Put(ctx context.Context, path string, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	conn, err := c.dialAndHandshake(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	parents := parentPaths(path)
	subs := make([]wireKeeperReq, 0, len(parents)+2)
	for _, p := range parents {
		subs = append(subs, wireKeeperReq{
			Op:   opCreateIfNotExists,
			Path: p,
		})
	}
	subs = append(subs, wireKeeperReq{
		Op:   opCreateIfNotExists,
		Path: path,
	})
	encoded := base64.StdEncoding.EncodeToString(data)
	subs = append(subs, wireKeeperReq{
		Op:      opSet,
		Path:    path,
		Data:    &encoded,
		Version: -1,
	})

	mutBytes, err := json.Marshal(wireMutation{
		Kind: mutKindRequest,
		Request: &wireKeeperReq{
			XID:         1,
			Op:          opMulti,
			SubRequests: subs,
		},
	})
	if err != nil {
		return err
	}

	reqID := c.nextReq.Add(1)
	corrID := c.corrID.Add(1)
	applyReq := encodeQuasarApplyReq(reqID, false, [][]byte{mutBytes})
	frame := wrapZAPCorrelated(corrID, zapReqFlagReq, encodeZAPRaw(zapOpClientApplyBatch, applyReq))
	if err := writeLEFrame(conn, frame); err != nil {
		return fmt.Errorf("quasarha: send apply batch: %w", err)
	}

	gotAck := false
	for {
		raw, err := readLEFrame(conn)
		if err != nil {
			return fmt.Errorf("quasarha: read apply reply: %w", err)
		}
		// 1. Correlated immediate ACK on 0x39.
		if gotCorr, flag, inner, ok := unwrapZAPCorrelated(raw); ok {
			if flag == zapReqFlagResp && gotCorr == corrID {
				op, payload, ok := decodeZAPRaw(inner)
				if !ok || op != zapOpClientApplyBatch {
					return fmt.Errorf("quasarha: unexpected apply ack op 0x%x", op)
				}
				ackOK, ackErr, err := decodeFinalizedAck(payload)
				if err != nil {
					return err
				}
				if !ackOK {
					return fmt.Errorf("quasarha: apply rejected: %s", ackErr)
				}
				gotAck = true
				continue
			}
			continue
		}
		// 2. Uncorrelated finalized 0x3D ApplyReply (skip 0x3C watch events).
		op, payload, ok := decodeZAPRaw(raw)
		if !ok {
			continue
		}
		if op == zapOpClientWatchEvent {
			continue
		}
		if op != zapOpClientApplyReply {
			continue
		}
		reply, err := decodeQuasarApplyResp(payload)
		if err != nil {
			return err
		}
		if reply.reqID != reqID {
			continue
		}
		if !reply.ok {
			return fmt.Errorf("quasarha: apply batch failed: %s", reply.err)
		}
		if len(reply.results) == 0 {
			return fmt.Errorf("quasarha: empty apply batch result")
		}
		if reply.results[0].err != "" {
			return fmt.Errorf("quasarha: apply item error: %s", reply.results[0].err)
		}
		var kresp wireKeeperResp
		if err := json.Unmarshal(reply.results[0].data, &kresp); err != nil {
			return fmt.Errorf("quasarha: decode keeper multi response: %w", err)
		}
		if kresp.Err != zkOK || kresp.MultiFailed {
			return fmt.Errorf("quasarha: keeper put %s failed (err=%d, multi_failed=%v)", path, kresp.Err, kresp.MultiFailed)
		}
		_ = gotAck
		return nil
	}
}

func (c *QuasarZAPClient) dialAndHandshake(ctx context.Context) (net.Conn, error) {
	deadline := time.Now().Add(c.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	var errs []error
	for i, addr := range c.addrs {
		// An address that does not answer costs its share of the time left.
		share := time.Until(deadline) / time.Duration(len(c.addrs)-i)
		conn, err := c.dial(ctx, addr, time.Now().Add(share))
		if err == nil {
			_ = conn.SetDeadline(deadline)
			return conn, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func (c *QuasarZAPClient) dial(ctx context.Context, addr string, deadline time.Time) (net.Conn, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	dialer := &net.Dialer{}
	tlsDialer := &tls.Dialer{
		NetDialer: dialer,
		Config:    c.tlsConfig.Clone(),
	}
	conn, err := tlsDialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("quasarha: dial Pure-PQ ZAP %s: %w", addr, err)
	}
	_ = conn.SetDeadline(deadline)

	hs := encodeZAPNodeIDHandshake(c.nodeID)
	if err := writeLEFrame(conn, hs); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("quasarha: send ZAP handshake to %s: %w", addr, err)
	}
	srvHS, err := readLEFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("quasarha: read ZAP server handshake from %s: %w", addr, err)
	}
	if _, ok := decodeZAPNodeIDHandshake(srvHS); !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("quasarha: invalid ZAP server handshake from %s", addr)
	}
	return conn, nil
}

func parentPaths(path string) []string {
	clean := "/" + strings.Trim(path, "/")
	parts := strings.Split(clean, "/")
	var out []string
	cur := ""
	for i := 1; i < len(parts)-1; i++ {
		if parts[i] == "" {
			continue
		}
		cur += "/" + parts[i]
		out = append(out, cur)
	}
	return out
}

// --- Binary ZAP v2 + Quasar RPC codecs (1-to-1 with daemon/src/ha/quasar_zap.rs) ---

func writeLEFrame(w io.Writer, frame []byte) error {
	if len(frame) == 0 || len(frame) > zapMaxFrameSize {
		return fmt.Errorf("quasarha: invalid outbound frame length %d", len(frame))
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(frame)
	return err
}

func readLEFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	flen := binary.LittleEndian.Uint32(hdr[:])
	if flen == 0 || flen > zapMaxFrameSize {
		return nil, fmt.Errorf("quasarha: invalid inbound frame length %d", flen)
	}
	buf := make([]byte, flen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func encodeZAPNodeIDHandshake(nodeID string) []byte {
	b := []byte(nodeID)
	if len(b) > zapMaxNodeIDLen {
		b = b[:zapMaxNodeIDLen]
	}
	buf := make([]byte, zapHeaderSize+64)
	copy(buf[0:4], "ZAP\x00")
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(zapHeaderSize))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(buf)))
	copy(buf[zapHeaderSize:zapHeaderSize+len(b)], b)
	binary.LittleEndian.PutUint32(buf[zapHeaderSize+zapMaxNodeIDLen:zapHeaderSize+64], uint32(len(b)))
	return buf
}

func decodeZAPNodeIDHandshake(raw []byte) (string, bool) {
	if len(raw) < zapHeaderSize+64 || string(raw[0:4]) != "ZAP\x00" {
		return "", false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != 1 && ver != zapWireVersion2 {
		return "", false
	}
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize+64 || totalSz > len(raw) || rootOff+64 > totalSz {
		return "", false
	}
	idLen := int(binary.LittleEndian.Uint32(raw[rootOff+zapMaxNodeIDLen : rootOff+64]))
	if idLen == 0 || idLen > zapMaxNodeIDLen {
		return "", false
	}
	return string(raw[rootOff : rootOff+idLen]), true
}

func encodeZAPRaw(op uint16, payload []byte) []byte {
	total := zapHeaderSize + 8 + len(payload)
	buf := make([]byte, total)
	copy(buf[0:4], "ZAP\x00")
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], op<<8)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(zapHeaderSize))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))
	if len(payload) > 0 {
		binary.LittleEndian.PutUint32(buf[zapHeaderSize:zapHeaderSize+4], 8)
		binary.LittleEndian.PutUint32(buf[zapHeaderSize+4:zapHeaderSize+8], uint32(len(payload)))
		copy(buf[zapHeaderSize+8:], payload)
	}
	return buf
}

func decodeZAPRaw(raw []byte) (uint16, []byte, bool) {
	if len(raw) < zapHeaderSize+8 || string(raw[0:4]) != "ZAP\x00" {
		return 0, nil, false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != 1 && ver != zapWireVersion2 {
		return 0, nil, false
	}
	flags := binary.LittleEndian.Uint16(raw[6:8])
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize+8 || totalSz > len(raw) || rootOff+8 > totalSz {
		return 0, nil, false
	}
	op := flags >> 8
	relOff := int(int32(binary.LittleEndian.Uint32(raw[rootOff : rootOff+4])))
	length := int(binary.LittleEndian.Uint32(raw[rootOff+4 : rootOff+8]))
	if length == 0 {
		return op, nil, true
	}
	start := rootOff + relOff
	end := start + length
	if start < zapHeaderSize || end > totalSz {
		return 0, nil, false
	}
	out := make([]byte, length)
	copy(out, raw[start:end])
	return op, out, true
}

func wrapZAPCorrelated(corrID, flag uint32, zapMsg []byte) []byte {
	out := make([]byte, zapCorrelatedHdrSize+len(zapMsg))
	binary.LittleEndian.PutUint32(out[0:4], corrID)
	binary.LittleEndian.PutUint32(out[4:8], flag)
	copy(out[zapCorrelatedHdrSize:], zapMsg)
	return out
}

func unwrapZAPCorrelated(frame []byte) (uint32, uint32, []byte, bool) {
	if len(frame) < zapCorrelatedHdrSize+zapHeaderSize {
		return 0, 0, nil, false
	}
	flag := binary.LittleEndian.Uint32(frame[4:8])
	if flag != zapReqFlagReq && flag != zapReqFlagResp {
		return 0, 0, nil, false
	}
	if string(frame[8:12]) != "ZAP\x00" {
		return 0, 0, nil, false
	}
	corrID := binary.LittleEndian.Uint32(frame[0:4])
	return corrID, flag, frame[zapCorrelatedHdrSize:], true
}

type binReaderBE struct {
	b   []byte
	pos int
}

func (r *binReaderBE) u8() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := r.b[r.pos]
	r.pos++
	return v, nil
}

func (r *binReaderBE) boolVal() (bool, error) {
	v, err := r.u8()
	return v != 0, err
}

func (r *binReaderBE) u32() (uint32, error) {
	if r.pos+4 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint32(r.b[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *binReaderBE) u64() (uint64, error) {
	if r.pos+8 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint64(r.b[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}

func (r *binReaderBE) skip(n int) error {
	if n < 0 || r.pos+n > len(r.b) {
		return io.ErrUnexpectedEOF
	}
	r.pos += n
	return nil
}

func (r *binReaderBE) bytesCopy() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	if int(n) > zapMaxFrameSize || r.pos+int(n) > len(r.b) {
		return nil, io.ErrUnexpectedEOF
	}
	out := make([]byte, n)
	copy(out, r.b[r.pos:r.pos+int(n)])
	r.pos += int(n)
	return out, nil
}

func (r *binReaderBE) str() (string, error) {
	b, err := r.bytesCopy()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func encodeQuasarApplyReq(reqID uint64, includeCert bool, payloads [][]byte) []byte {
	total := 16
	for _, p := range payloads {
		total += 4 + len(p)
	}
	dst := make([]byte, 0, total)
	dst = binary.BigEndian.AppendUint64(dst, reqID)
	if includeCert {
		dst = append(dst, 1)
	} else {
		dst = append(dst, 0)
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(payloads)))
	for _, p := range payloads {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(p)))
		dst = append(dst, p...)
	}
	return dst
}

func decodeFinalizedAck(raw []byte) (bool, string, error) {
	r := binReaderBE{b: raw}
	ok, err := r.boolVal()
	if err != nil {
		return false, "", err
	}
	if _, err := r.u64(); err != nil {
		return false, "", err
	}
	errStr, err := r.str()
	if err != nil {
		return false, "", err
	}
	return ok, errStr, nil
}

type quasarReadResp struct {
	ok   bool
	err  string
	data []byte
}

func decodeQuasarReadResp(raw []byte) (quasarReadResp, error) {
	r := binReaderBE{b: raw}
	var out quasarReadResp
	var err error
	if out.ok, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.err, err = r.str(); err != nil {
		return out, err
	}
	if _, err = r.u64(); err != nil { // epoch
		return out, err
	}
	if _, err = r.u64(); err != nil { // height
		return out, err
	}
	if err = r.skip(32); err != nil { // state_hash
		return out, err
	}
	if out.data, err = r.bytesCopy(); err != nil {
		return out, err
	}
	return out, nil
}

type quasarApplyItem struct {
	data []byte
	err  string
}

type quasarApplyResp struct {
	reqID   uint64
	ok      bool
	err     string
	results []quasarApplyItem
}

func decodeQuasarApplyResp(raw []byte) (quasarApplyResp, error) {
	r := binReaderBE{b: raw}
	var out quasarApplyResp
	var err error
	if out.reqID, err = r.u64(); err != nil {
		return out, err
	}
	if out.ok, err = r.boolVal(); err != nil {
		return out, err
	}
	if out.err, err = r.str(); err != nil {
		return out, err
	}
	if _, err = r.u64(); err != nil { // epoch
		return out, err
	}
	if _, err = r.u64(); err != nil { // height
		return out, err
	}
	if err = r.skip(32); err != nil { // state_hash
		return out, err
	}
	n, err := r.u32()
	if err != nil {
		return out, err
	}
	if n > 0 {
		out.results = make([]quasarApplyItem, n)
		for i := uint32(0); i < n; i++ {
			if out.results[i].data, err = r.bytesCopy(); err != nil {
				return out, err
			}
			if out.results[i].err, err = r.str(); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}
