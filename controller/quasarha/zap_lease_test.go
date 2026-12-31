// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"
)

func encodeTestZAPLeaseResp(ok, exists bool, errCode uint8, modRev int64, val []byte, errMsg string) []byte {
	out := make([]byte, 1+1+1+8+4+len(val)+2+len(errMsg))
	if ok {
		out[0] = 1
	}
	if exists {
		out[1] = 1
	}
	out[2] = errCode
	binary.LittleEndian.PutUint64(out[3:11], uint64(modRev))
	binary.LittleEndian.PutUint32(out[11:15], uint32(len(val)))
	copy(out[15:15+len(val)], val)
	pos := 15 + len(val)
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(errMsg)))
	copy(out[pos+2:], errMsg)
	return out
}

func startTestPurePQZAPLeaseServer(t *testing.T, srvTLS *tls.Config, tree map[string][]byte) (string, func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	var (
		mu      sync.Mutex
		rev     int64
		records = map[string]struct {
			modRev int64
			val    []byte
		}{}
	)

	handle := func(c net.Conn) {
		defer c.Close()
		hs, err := readLEFrame(c)
		if err != nil {
			return
		}
		if _, ok := decodeZAPNodeIDHandshake(hs); !ok {
			return
		}
		if err := writeLEFrame(c, encodeZAPNodeIDHandshake("mock-hanzod")); err != nil {
			return
		}
		for {
			raw, err := readLEFrame(c)
			if err != nil {
				return
			}
			corrID, flag, inner, ok := unwrapZAPCorrelated(raw)
			if !ok || flag != zapReqFlagReq {
				continue
			}
			op, pay, ok := decodeZAPRaw(inner)
			if !ok {
				continue
			}
			var respOp uint16
			var rpay []byte
			switch op {
			case zapOpLeaseGet:
				respOp = zapOpLeaseGetResp
				klen := int(binary.LittleEndian.Uint16(pay[0:2]))
				key := string(pay[2 : 2+klen])
				mu.Lock()
				rec, exists := records[key]
				mu.Unlock()
				if !exists {
					rpay = encodeTestZAPLeaseResp(true, false, zapLeaseErrOK, 0, nil, "")
				} else {
					rpay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, rec.modRev, rec.val, "")
				}
			case zapOpTreeRead:
				respOp = zapOpTreeRead
				rpay = encodeTestTreeRead(pay, tree)
			case zapOpLeaseCreate:
				respOp = zapOpLeaseCreateResp
				pos := 0
				klen := int(binary.LittleEndian.Uint16(pay[pos : pos+2]))
				pos += 2
				key := string(pay[pos : pos+klen])
				pos += klen
				slen := int(binary.LittleEndian.Uint16(pay[pos : pos+2]))
				pos += 2 + slen
				vlen := int(binary.LittleEndian.Uint32(pay[pos : pos+4]))
				pos += 4
				val := append([]byte(nil), pay[pos:pos+vlen]...)
				mu.Lock()
				if cur, exists := records[key]; exists {
					rpay = encodeTestZAPLeaseResp(false, true, zapLeaseErrConflict, cur.modRev, cur.val, "exists")
				} else {
					rev++
					records[key] = struct {
						modRev int64
						val    []byte
					}{modRev: rev, val: val}
					rpay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, rev, val, "")
				}
				mu.Unlock()
			case zapOpLeaseCAS:
				respOp = zapOpLeaseCASResp
				pos := 0
				klen := int(binary.LittleEndian.Uint16(pay[pos : pos+2]))
				pos += 2
				key := string(pay[pos : pos+klen])
				pos += klen
				expRev := int64(binary.LittleEndian.Uint64(pay[pos : pos+8]))
				pos += 8
				slen := int(binary.LittleEndian.Uint16(pay[pos : pos+2]))
				pos += 2 + slen
				vlen := int(binary.LittleEndian.Uint32(pay[pos : pos+4]))
				pos += 4
				val := append([]byte(nil), pay[pos:pos+vlen]...)
				mu.Lock()
				cur, exists := records[key]
				if !exists || cur.modRev != expRev {
					rpay = encodeTestZAPLeaseResp(false, exists, zapLeaseErrConflict, cur.modRev, cur.val, "conflict")
				} else {
					var prevL, nextL WriterLease
					_ = json.Unmarshal(cur.val, &prevL)
					_ = json.Unmarshal(val, &nextL)
					if nextL.Epoch < prevL.Epoch {
						rpay = encodeTestZAPLeaseResp(false, true, zapLeaseErrStaleEpoch, cur.modRev, cur.val, "stale")
					} else {
						rev++
						records[key] = struct {
							modRev int64
							val    []byte
						}{modRev: rev, val: val}
						rpay = encodeTestZAPLeaseResp(true, true, zapLeaseErrOK, rev, val, "")
					}
				}
				mu.Unlock()
			}
			_ = writeLEFrame(c, wrapZAPCorrelated(corrID, zapReqFlagResp, encodeZAPRaw(respOp, rpay)))
		}
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestQuasarZAPLeaseClientPurePQ(t *testing.T) {
	if !IsZAPLeaseEndpoints([]string{"zap+pq://192.0.2.1:9182"}) {
		t.Fatal("expected zap+pq:// to be detected as ZAP lease endpoint")
	}
	if !IsZAPLeaseEndpoints([]string{"192.0.2.1:9182"}) {
		t.Fatal("expected :9182 to be detected as ZAP lease endpoint")
	}
	if IsZAPLeaseEndpoints([]string{"https://192.0.2.1:9183"}) {
		t.Fatal("expected https://:9183 not to be treated as ZAP endpoint")
	}

	tlsDir, srvTLS := writePurePQTestCertDir(t)
	addr, stop := startTestPurePQZAPLeaseServer(t, srvTLS, nil)
	defer stop()

	cliTLS, err := LoadPurePQTLSConfig(tlsDir, "hanzo-pq-zap.internal")
	if err != nil {
		t.Fatalf("LoadPurePQTLSConfig: %v", err)
	}
	client, err := NewQuasarZAPLeaseClient(Config{
		Endpoints:  []string{"zap+pq://127.0.0.1:1", "zap+pq://" + addr},
		Service:    "zt",
		NodeID:     "node-a",
		RPCTimeout: 3 * time.Second,
	}, cliTLS)
	if err != nil {
		t.Fatalf("NewQuasarZAPLeaseClient: %v", err)
	}

	now := time.Now().UTC()
	rec, won, err := TryAcquire(context.Background(), client, DefaultLeaseKey, "node-a", "192.0.2.1:1280", 30*time.Second, now)
	if err != nil || !won || rec.Lease.Epoch != 1 || rec.ModRev != 1 {
		t.Fatalf("TryAcquire failed: rec=%+v won=%v err=%v", rec, won, err)
	}
	rec2, err := Renew(context.Background(), client, rec, 30*time.Second, now.Add(5*time.Second))
	if err != nil || rec2.ModRev != 2 || rec2.Lease.Epoch != 1 {
		t.Fatalf("Renew failed: rec2=%+v err=%v", rec2, err)
	}
	if err := Release(context.Background(), client, rec2, now.Add(6*time.Second)); err != nil {
		t.Fatalf("Release failed: %v", err)
	}
	rec3, won3, err := TryAcquire(context.Background(), client, DefaultLeaseKey, "node-b", "192.0.2.2:1280", 30*time.Second, now.Add(7*time.Second))
	if err != nil || !won3 || rec3.Lease.Epoch != 2 || rec3.Lease.Node != "node-b" {
		t.Fatalf("Takeover failed: rec3=%+v won3=%v err=%v", rec3, won3, err)
	}
}
