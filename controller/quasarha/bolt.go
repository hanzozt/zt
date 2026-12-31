// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// A controller that stored its data in BoltDB kept its snapshot in hanzod's tree
// store: a JSON envelope around the gzipped file. This file reads that snapshot so
// its data moves into ZapDB, and never writes one. It can go once no controller
// older than ZapDB runs and every fabric has an HZQ2 snapshot.

const (
	zapOpTreeRead uint16 = 0x3A

	treeOpGet    = 4
	treeOK       = 0
	treeNotFound = -101

	boltSnapshotVersion = 1
)

type boltSnapshot struct {
	Version   int       `json:"version"`
	Epoch     uint64    `json:"epoch"`
	Owner     string    `json:"owner"`
	SHA256    string    `json:"sha256"`
	UpdatedAt time.Time `json:"updated_at"`
	DB        []byte    `json:"db_gz_b64"`
}

func readBoltSnapshot(ctx context.Context, store SnapshotStore, path string) (boltSnapshot, error) {
	raw, err := store.GetTree(ctx, path)
	if err != nil {
		return boltSnapshot{}, err
	}
	var s boltSnapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return boltSnapshot{}, fmt.Errorf("quasarha: decode BoltDB snapshot: %w", err)
	}
	if s.Version != boltSnapshotVersion || len(s.DB) == 0 {
		return boltSnapshot{}, fmt.Errorf("quasarha: BoltDB snapshot has version %d and %d bytes", s.Version, len(s.DB))
	}
	return s, nil
}

// install writes the data in s to a ZapDB store at dbPath.
func (s boltSnapshot) install(dbPath string) (SnapshotManifest, bool, error) {
	m := SnapshotManifest{Version: boltSnapshotVersion, Epoch: s.Epoch, Owner: s.Owner, UpdatedAt: s.UpdatedAt, PayloadBytes: uint64(len(s.DB))}
	sum, err := hex.DecodeString(s.SHA256)
	if err != nil || len(sum) != len(m.SHA256) {
		return m, false, fmt.Errorf("quasarha: BoltDB snapshot has a malformed sha256 %q", s.SHA256)
	}
	copy(m.SHA256[:], sum)
	r, err := gzip.NewReader(bytes.NewReader(s.DB))
	if err != nil {
		return m, false, fmt.Errorf("quasarha: open BoltDB snapshot: %w", err)
	}
	n, err := installStore(r, m.SHA256, dbPath)
	m.RawBytes = uint64(n)
	return m, err == nil, err
}

// GetTree reads the value at path in hanzod's tree store (0x3A), a namespace
// apart from the raw keys Get reads.
func (s zapBinarySnapshotStore) GetTree(ctx context.Context, path string) ([]byte, error) {
	query, err := json.Marshal(struct {
		Op   int    `json:"op"`
		Path string `json:"path"`
	}{treeOpGet, path})
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, addr := range s.c.orderedEndpoints() {
		raw, err := s.c.doSingle(ctx, addr, zapOpTreeRead, zapOpTreeRead, query)
		if err == nil {
			var value []byte
			if value, err = decodeTreeRead(raw); err == nil || errors.Is(err, ErrSnapshotNotFound) {
				return value, err
			}
		}
		errs = append(errs, fmt.Errorf("%s: %w", addr, err))
		s.c.advanceEndpoint()
	}
	return nil, fmt.Errorf("quasarha: tree read %s: %w", path, errors.Join(errs...))
}

// decodeTreeRead decodes [ok:1][err:4+n][epoch:8][height:8][state_hash:32][data:4+n],
// big endian, where data is a JSON tree reply.
func decodeTreeRead(raw []byte) ([]byte, error) {
	field := func(b []byte) (value, rest []byte, ok bool) {
		if len(b) < 4 {
			return nil, nil, false
		}
		n := uint64(binary.BigEndian.Uint32(b))
		if uint64(len(b)-4) < n {
			return nil, nil, false
		}
		return b[4 : 4+n], b[4+n:], true
	}
	if len(raw) == 0 {
		return nil, errors.New("truncated tree reply")
	}
	msg, rest, ok := field(raw[1:])
	if !ok || len(rest) < 48 {
		return nil, errors.New("truncated tree reply")
	}
	if raw[0] == 0 {
		return nil, fmt.Errorf("tree read refused: %s", msg)
	}
	data, _, ok := field(rest[48:])
	if !ok {
		return nil, errors.New("truncated tree reply")
	}
	var reply struct {
		Err  int
		Data []byte
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		return nil, fmt.Errorf("decode tree reply: %w", err)
	}
	if reply.Err == treeNotFound || reply.Err == treeOK && len(reply.Data) == 0 {
		return nil, ErrSnapshotNotFound
	}
	if reply.Err != treeOK {
		return nil, fmt.Errorf("tree read error %d", reply.Err)
	}
	return reply.Data, nil
}
