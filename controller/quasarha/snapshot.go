// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hanzozt/storage/boltz"
	"go.etcd.io/bbolt"
	"gopkg.in/yaml.v3"
)

const (
	snapshotFormatVersion = 1
	maxUncompressedDBSize = 512 * 1024 * 1024 // 512 MiB safety guard
)

// SnapshotEnvelope is the integrity-checked payload stored at HA_SNAPSHOT_PATH
// inside hanzod's Quasar BFT finalized log.
type SnapshotEnvelope struct {
	Version   int       `json:"version"`
	Epoch     uint64    `json:"epoch"`
	Owner     string    `json:"owner"`
	SHA256    string    `json:"sha256"`
	RawBytes  int64     `json:"raw_bytes"`
	GzBytes   int       `json:"gz_bytes"`
	UpdatedAt time.Time `json:"updated_at"`
	DBGzB64   string    `json:"db_gz_b64"`
}

// DBPathFromConfig extracts the `db:` path from a ZT controller YAML config.
func DBPathFromConfig(cfgPath string) (string, error) {
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return "", fmt.Errorf("quasarha: read controller config %s: %w", cfgPath, err)
	}
	var parsed struct {
		DB string `yaml:"db"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("quasarha: parse controller config %s: %w", cfgPath, err)
	}
	dbPath := strings.TrimSpace(parsed.DB)
	if dbPath == "" {
		return "", fmt.Errorf("quasarha: controller config %s has empty db path", cfgPath)
	}
	return dbPath, nil
}

// CaptureSnapshot streams a consistent online BoltDB snapshot via boltz.Db,
// compresses it with gzip, hashes the uncompressed database with SHA-256, and
// returns the serialized SnapshotEnvelope JSON alongside the raw SHA-256 hex.
func CaptureSnapshot(db boltz.Db, epoch uint64, owner string, now time.Time) ([]byte, string, int64, error) {
	if db == nil {
		return nil, "", 0, fmt.Errorf("quasarha: nil boltz.Db")
	}
	var gzBuf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestSpeed)
	if err != nil {
		return nil, "", 0, err
	}
	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(gzw, hasher)}

	if err := db.StreamToWriter(cw); err != nil {
		_ = gzw.Close()
		return nil, "", 0, fmt.Errorf("quasarha: stream online BoltDB snapshot: %w", err)
	}
	if err := gzw.Close(); err != nil {
		return nil, "", 0, fmt.Errorf("quasarha: finalize gzip snapshot: %w", err)
	}

	sumHex := hex.EncodeToString(hasher.Sum(nil))
	env := SnapshotEnvelope{
		Version:   snapshotFormatVersion,
		Epoch:     epoch,
		Owner:     owner,
		SHA256:    sumHex,
		RawBytes:  cw.n,
		GzBytes:   gzBuf.Len(),
		UpdatedAt: now.UTC(),
		DBGzB64:   base64.StdEncoding.EncodeToString(gzBuf.Bytes()),
	}
	raw, err := json.Marshal(&env)
	if err != nil {
		return nil, "", 0, err
	}
	return raw, sumHex, cw.n, nil
}

// FileSHA256 returns the lowercase hex SHA-256 of path, or ("", nil) if absent.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RestoreSnapshot verifies a SnapshotEnvelope (version, gzip stream, SHA-256,
// and BoltDB structural readability via bbolt.Open ReadOnly) and atomically
// installs it at dbPath. Returns (env, restored, error).
func RestoreSnapshot(envelopeRaw []byte, dbPath string) (SnapshotEnvelope, bool, error) {
	var env SnapshotEnvelope
	if err := json.Unmarshal(envelopeRaw, &env); err != nil {
		return env, false, fmt.Errorf("quasarha: decode snapshot envelope: %w", err)
	}
	if env.Version != snapshotFormatVersion {
		return env, false, fmt.Errorf("quasarha: unsupported snapshot version %d", env.Version)
	}
	if env.SHA256 == "" || env.DBGzB64 == "" {
		return env, false, fmt.Errorf("quasarha: snapshot envelope missing sha256 or payload")
	}

	// Skip rewrite if local BoltDB already matches the exact Quasar snapshot hash.
	if localSum, err := FileSHA256(dbPath); err == nil && localSum != "" && strings.EqualFold(localSum, env.SHA256) {
		return env, false, nil
	}

	gzBytes, err := base64.StdEncoding.DecodeString(env.DBGzB64)
	if err != nil {
		return env, false, fmt.Errorf("quasarha: decode snapshot base64: %w", err)
	}
	gzr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return env, false, fmt.Errorf("quasarha: open snapshot gzip: %w", err)
	}
	defer gzr.Close()

	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return env, false, fmt.Errorf("quasarha: ensure db dir %s: %w", dir, err)
	}
	tmpPath := fmt.Sprintf("%s.quasar.%d.tmp", dbPath, time.Now().UnixNano())
	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return env, false, fmt.Errorf("quasarha: create temp db file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	limited := io.LimitReader(gzr, maxUncompressedDBSize+1)
	n, err := io.Copy(io.MultiWriter(tmpFile, h), limited)
	if err != nil {
		_ = tmpFile.Close()
		return env, false, fmt.Errorf("quasarha: gunzip snapshot: %w", err)
	}
	if n > maxUncompressedDBSize {
		_ = tmpFile.Close()
		return env, false, fmt.Errorf("quasarha: uncompressed snapshot exceeds safety limit")
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return env, false, fmt.Errorf("quasarha: sync temp db: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return env, false, fmt.Errorf("quasarha: close temp db: %w", err)
	}

	gotSum := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(gotSum, env.SHA256) {
		return env, false, fmt.Errorf("quasarha: snapshot sha256 mismatch (want %s, got %s)", env.SHA256, gotSum)
	}

	// Structural verification: open with bbolt ReadOnly before touching live dbPath.
	bdb, err := bbolt.Open(tmpPath, 0o600, &bbolt.Options{ReadOnly: true, Timeout: 2 * time.Second})
	if err != nil {
		return env, false, fmt.Errorf("quasarha: verify restored BoltDB: %w", err)
	}
	if err := bdb.Close(); err != nil {
		return env, false, fmt.Errorf("quasarha: close verified BoltDB: %w", err)
	}

	if err := os.Rename(tmpPath, dbPath); err != nil {
		return env, false, fmt.Errorf("quasarha: atomic install db %s: %w", dbPath, err)
	}
	cleanup = false
	return env, true, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
