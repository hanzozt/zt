// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hanzozt/storage"
	"github.com/klauspost/compress/zstd"
	"gopkg.in/yaml.v3"
	"lux.network/zapdb/bucket"
)

const (
	snapshotMagic           = "HZQ2"
	snapshotFormatVersion   = uint16(2)
	snapshotCodecZstd       = uint16(1)
	snapshotManifestHdrSize = 80
	maxUncompressedDBSize   = 512 * 1024 * 1024 // 512 MiB safety guard
	maxSnapshotChunks       = 4096
)

// SnapshotManifest is the pure-binary HZQ2 header committed atomically at
// HA_SNAPSHOT_PATH in hanzod's Quasar BFT store after all binary chunks land.
type SnapshotManifest struct {
	Version      uint16
	Codec        uint16
	Epoch        uint64
	RawBytes     uint64
	PayloadBytes uint64
	UpdatedAt    time.Time
	SHA256       [32]byte
	Slot         uint8
	ChunkCount   uint16
	ChunkSize    uint32
	Owner        string
	ChunkPrefix  string
}

// SHA256Hex returns the lowercase hex representation of m.SHA256.
func (m SnapshotManifest) SHA256Hex() string {
	return hex.EncodeToString(m.SHA256[:])
}

// EncodeManifest encodes m into the pure-binary HZQ2 wire format (zero JSON, zero base64).
func EncodeManifest(m SnapshotManifest) ([]byte, error) {
	if len(m.Owner) > 0xFFFF || len(m.ChunkPrefix) > 0xFFFF {
		return nil, fmt.Errorf("quasarha: manifest string field too large")
	}
	total := snapshotManifestHdrSize + 2 + len(m.Owner) + 2 + len(m.ChunkPrefix)
	buf := make([]byte, total)
	copy(buf[0:4], snapshotMagic)
	binary.LittleEndian.PutUint16(buf[4:6], snapshotFormatVersion)
	binary.LittleEndian.PutUint16(buf[6:8], m.Codec)
	binary.LittleEndian.PutUint64(buf[8:16], m.Epoch)
	binary.LittleEndian.PutUint64(buf[16:24], m.RawBytes)
	binary.LittleEndian.PutUint64(buf[24:32], m.PayloadBytes)
	binary.LittleEndian.PutUint64(buf[32:40], uint64(m.UpdatedAt.UTC().UnixNano()))
	copy(buf[40:72], m.SHA256[:])
	buf[72] = m.Slot & 1
	buf[73] = 0
	binary.LittleEndian.PutUint16(buf[74:76], m.ChunkCount)
	binary.LittleEndian.PutUint32(buf[76:80], m.ChunkSize)

	pos := snapshotManifestHdrSize
	binary.LittleEndian.PutUint16(buf[pos:pos+2], uint16(len(m.Owner)))
	pos += 2
	copy(buf[pos:pos+len(m.Owner)], m.Owner)
	pos += len(m.Owner)
	binary.LittleEndian.PutUint16(buf[pos:pos+2], uint16(len(m.ChunkPrefix)))
	pos += 2
	copy(buf[pos:pos+len(m.ChunkPrefix)], m.ChunkPrefix)
	return buf, nil
}

// DecodeManifest decodes and validates a pure-binary HZQ2 manifest.
func DecodeManifest(raw []byte) (SnapshotManifest, error) {
	if len(raw) < snapshotManifestHdrSize+4 {
		return SnapshotManifest{}, fmt.Errorf("quasarha: truncated binary manifest (%d bytes)", len(raw))
	}
	if string(raw[0:4]) != snapshotMagic {
		return SnapshotManifest{}, fmt.Errorf("quasarha: invalid snapshot magic %q (want %q)", string(raw[0:4]), snapshotMagic)
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != snapshotFormatVersion {
		return SnapshotManifest{}, fmt.Errorf("quasarha: unsupported snapshot version %d", ver)
	}
	codec := binary.LittleEndian.Uint16(raw[6:8])
	if codec != snapshotCodecZstd {
		return SnapshotManifest{}, fmt.Errorf("quasarha: unsupported snapshot codec %d", codec)
	}
	var m SnapshotManifest
	m.Version = ver
	m.Codec = codec
	m.Epoch = binary.LittleEndian.Uint64(raw[8:16])
	m.RawBytes = binary.LittleEndian.Uint64(raw[16:24])
	m.PayloadBytes = binary.LittleEndian.Uint64(raw[24:32])
	m.UpdatedAt = time.Unix(0, int64(binary.LittleEndian.Uint64(raw[32:40]))).UTC()
	copy(m.SHA256[:], raw[40:72])
	m.Slot = raw[72] & 1
	m.ChunkCount = binary.LittleEndian.Uint16(raw[74:76])
	m.ChunkSize = binary.LittleEndian.Uint32(raw[76:80])

	pos := snapshotManifestHdrSize
	ownerLen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if pos+ownerLen+2 > len(raw) {
		return SnapshotManifest{}, fmt.Errorf("quasarha: truncated manifest owner")
	}
	m.Owner = string(raw[pos : pos+ownerLen])
	pos += ownerLen
	prefixLen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if pos+prefixLen > len(raw) {
		return SnapshotManifest{}, fmt.Errorf("quasarha: truncated manifest chunk prefix")
	}
	m.ChunkPrefix = string(raw[pos : pos+prefixLen])

	if m.ChunkCount == 0 || int(m.ChunkCount) > maxSnapshotChunks {
		return SnapshotManifest{}, fmt.Errorf("quasarha: invalid chunk count %d", m.ChunkCount)
	}
	if m.RawBytes == 0 || m.RawBytes > maxUncompressedDBSize {
		return SnapshotManifest{}, fmt.Errorf("quasarha: invalid raw snapshot size %d", m.RawBytes)
	}
	if m.PayloadBytes == 0 || m.PayloadBytes > maxUncompressedDBSize {
		return SnapshotManifest{}, fmt.Errorf("quasarha: invalid compressed snapshot size %d", m.PayloadBytes)
	}
	if !strings.HasPrefix(m.ChunkPrefix, "/hanzo/ha/") || strings.Contains(m.ChunkPrefix, "..") {
		return SnapshotManifest{}, fmt.Errorf("quasarha: invalid chunk prefix %q", m.ChunkPrefix)
	}
	return m, nil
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

// CaptureSnapshot streams a deterministic online ZapDB dump via storage.Db,
// compresses it with zstd, and hashes the uncompressed dump with SHA-256.
func CaptureSnapshot(db storage.Db) ([]byte, [32]byte, int64, error) {
	var zero [32]byte
	if db == nil {
		return nil, zero, 0, fmt.Errorf("quasarha: nil storage.Db")
	}
	var zstdBuf bytes.Buffer
	zw, err := zstd.NewWriter(&zstdBuf, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, zero, 0, fmt.Errorf("quasarha: init zstd writer: %w", err)
	}
	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(zw, hasher)}

	if err := db.StreamToWriter(cw); err != nil {
		_ = zw.Close()
		return nil, zero, 0, fmt.Errorf("quasarha: stream online ZapDB snapshot: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, zero, 0, fmt.Errorf("quasarha: finalize zstd snapshot: %w", err)
	}

	var sum [32]byte
	copy(sum[:], hasher.Sum(nil))
	return zstdBuf.Bytes(), sum, cw.n, nil
}

// PublishSnapshot splits a zstd-compressed ZapDB payload into bounded raw binary
// chunks (<= maxChunk, default 128 KiB), writes each chunk under an alternating
// 2-slot prefix via pure binary ZAP, yields chunkDelay between chunks, and
// commits the binary HZQ2 manifest atomically at snapshotPath LAST.
func PublishSnapshot(
	ctx context.Context,
	store SnapshotStore,
	snapshotPath string,
	payload []byte,
	sum [32]byte,
	rawBytes int64,
	epoch uint64,
	owner string,
	slot uint8,
	maxChunk int,
	chunkDelay time.Duration,
	now time.Time,
) (SnapshotManifest, error) {
	if len(payload) == 0 {
		return SnapshotManifest{}, fmt.Errorf("quasarha: empty snapshot payload")
	}
	maxChunk = clampChunkBytes(maxChunk)
	chunkCount := (len(payload) + maxChunk - 1) / maxChunk
	if chunkCount > maxSnapshotChunks {
		return SnapshotManifest{}, fmt.Errorf("quasarha: snapshot requires %d chunks (max %d)", chunkCount, maxSnapshotChunks)
	}

	slot &= 1
	prefix := fmt.Sprintf("%s/chunks/%d", strings.TrimRight(snapshotPath, "/"), slot)
	for i := 0; i < chunkCount; i++ {
		if ctx.Err() != nil {
			return SnapshotManifest{}, ctx.Err()
		}
		start := i * maxChunk
		end := start + maxChunk
		if end > len(payload) {
			end = len(payload)
		}
		chunkKey := fmt.Sprintf("%s/%d", prefix, i)
		if err := store.Put(ctx, chunkKey, payload[start:end]); err != nil {
			return SnapshotManifest{}, fmt.Errorf("quasarha: put chunk %d/%d (%s): %w", i+1, chunkCount, chunkKey, err)
		}
		if chunkDelay > 0 && i+1 < chunkCount {
			if !sleepCtx(ctx, chunkDelay) {
				return SnapshotManifest{}, ctx.Err()
			}
		}
	}

	manifest := SnapshotManifest{
		Version:      snapshotFormatVersion,
		Codec:        snapshotCodecZstd,
		Epoch:        epoch,
		RawBytes:     uint64(rawBytes),
		PayloadBytes: uint64(len(payload)),
		UpdatedAt:    now.UTC(),
		SHA256:       sum,
		Slot:         slot,
		ChunkCount:   uint16(chunkCount),
		ChunkSize:    uint32(maxChunk),
		Owner:        owner,
		ChunkPrefix:  prefix,
	}
	rawManifest, err := EncodeManifest(manifest)
	if err != nil {
		return SnapshotManifest{}, err
	}
	if err := store.Put(ctx, snapshotPath, rawManifest); err != nil {
		return SnapshotManifest{}, fmt.Errorf("quasarha: commit binary manifest %s: %w", snapshotPath, err)
	}
	return manifest, nil
}

// LocalDBSHA256 computes the deterministic SHA-256 of the local ZapDB store's
// canonical dump, or returns (zero, false, nil) if dbPath is absent or not yet a ZapDB store.
func LocalDBSHA256(dbPath string) ([32]byte, bool, error) {
	var zero [32]byte
	info, err := os.Stat(dbPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return zero, false, nil
		}
		return zero, false, err
	}
	if !info.IsDir() {
		return zero, false, nil
	}
	bdb, err := bucket.Open(dbPath, &bucket.Options{ReadOnly: true})
	if err != nil {
		return zero, false, err
	}
	defer func() { _ = bdb.Close() }()

	h := sha256.New()
	if err := bdb.View(func(tx storage.Tx) error {
		_, err := tx.WriteTo(h)
		return err
	}); err != nil {
		return zero, false, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, true, nil
}

// RestoreSnapshot installs the newest snapshot kept for snapshotPath at dbPath and
// reports what it holds. The newest is the one written under the higher lease epoch:
// the HZQ2 snapshot, or a BoltDB one while controllers that write those still run. A
// local ZapDB that already matches is left alone. Nothing at dbPath changes unless
// the snapshot verifies.
func RestoreSnapshot(ctx context.Context, store SnapshotStore, snapshotPath, dbPath string) (SnapshotManifest, bool, error) {
	manifest, err := readManifest(ctx, store, snapshotPath)
	missing := errors.Is(err, ErrSnapshotNotFound)
	if err != nil && !missing {
		return SnapshotManifest{}, false, err
	}
	bolt, boltErr := readBoltSnapshot(ctx, store, snapshotPath)
	switch {
	case boltErr == nil && (missing || bolt.Epoch > manifest.Epoch):
		return bolt.install(dbPath)
	case missing:
		// Not found, or a snapshot that cannot be read: never take that for a new fabric.
		return SnapshotManifest{}, false, boltErr
	}
	// An HZQ2 snapshot stands on its own, so a tree store that cannot be read does not
	// stop a controller from leading.

	// Skip rewrite if local ZapDB already matches the exact deterministic dump SHA-256.
	if localSum, ok, err := LocalDBSHA256(dbPath); err == nil && ok && localSum == manifest.SHA256 {
		return manifest, false, nil
	}
	payload, err := readChunks(ctx, store, manifest)
	if err != nil {
		return manifest, false, err
	}
	zr, err := zstd.NewReader(bytes.NewReader(payload), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return manifest, false, fmt.Errorf("quasarha: open snapshot zstd: %w", err)
	}
	defer zr.Close()
	_, err = installStore(zr, manifest.SHA256, dbPath)
	return manifest, err == nil, err
}

func readManifest(ctx context.Context, store SnapshotStore, snapshotPath string) (SnapshotManifest, error) {
	raw, err := store.Get(ctx, snapshotPath)
	if err != nil {
		return SnapshotManifest{}, err
	}
	if len(raw) == 0 {
		return SnapshotManifest{}, ErrSnapshotNotFound
	}
	return DecodeManifest(raw)
}

// readChunks assembles the compressed snapshot m describes.
func readChunks(ctx context.Context, store SnapshotStore, m SnapshotManifest) ([]byte, error) {
	payload := make([]byte, 0, m.PayloadBytes)
	for i := 0; i < int(m.ChunkCount); i++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		chunkKey := fmt.Sprintf("%s/%d", m.ChunkPrefix, i)
		chunk, err := store.Get(ctx, chunkKey)
		if err != nil {
			return nil, fmt.Errorf("quasarha: get chunk %d/%d (%s): %w", i+1, m.ChunkCount, chunkKey, err)
		}
		payload = append(payload, chunk...)
		if uint64(len(payload)) > m.PayloadBytes {
			return nil, fmt.Errorf("quasarha: assembled chunk bytes %d exceed manifest payload_bytes %d", len(payload), m.PayloadBytes)
		}
	}
	if uint64(len(payload)) != m.PayloadBytes {
		return nil, fmt.Errorf("quasarha: assembled chunk bytes %d != manifest payload_bytes %d", len(payload), m.PayloadBytes)
	}
	return payload, nil
}

// installStore builds a ZapDB store from r, a dump or the bytes of a BoltDB file
// hashing to want, and swaps it into dbPath. It returns the bytes read from r.
func installStore(r io.Reader, want [32]byte, dbPath string) (int64, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, fmt.Errorf("quasarha: ensure db dir %s: %w", dir, err)
	}
	tmpPath := fmt.Sprintf("%s.quasar.%d.tmp", dbPath, time.Now().UnixNano())
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(tmpPath)
		}
	}()

	h := sha256.New()
	limited := &countingReader{r: io.LimitReader(r, maxUncompressedDBSize+1)}
	tee := io.TeeReader(limited, h)

	if err := bucket.Restore(tmpPath, tee); err != nil {
		return limited.n, fmt.Errorf("quasarha: restore ZapDB snapshot: %w", err)
	}
	// Drain any trailing bytes so SHA-256 covers the full stream.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return limited.n, fmt.Errorf("quasarha: drain snapshot stream: %w", err)
	}
	if limited.n > maxUncompressedDBSize {
		return limited.n, fmt.Errorf("quasarha: uncompressed snapshot exceeds safety limit")
	}

	var got [32]byte
	copy(got[:], h.Sum(nil))
	if got != want {
		return limited.n, fmt.Errorf("quasarha: snapshot sha256 mismatch (want %x, got %x)", want, got)
	}

	// Structural verification: open restored ZapDB store ReadOnly before touching live dbPath.
	vdb, err := bucket.Open(tmpPath, &bucket.Options{ReadOnly: true})
	if err != nil {
		return limited.n, fmt.Errorf("quasarha: verify restored ZapDB: %w", err)
	}
	if err := vdb.Close(); err != nil {
		return limited.n, fmt.Errorf("quasarha: close verified ZapDB: %w", err)
	}

	// Atomic directory swap; what was at dbPath may be a store or a BoltDB file.
	backupPath := dbPath + ".previous"
	if err := os.RemoveAll(backupPath); err != nil {
		return limited.n, fmt.Errorf("quasarha: remove old backup %s: %w", backupPath, err)
	}
	hadExisting := false
	if _, err := os.Lstat(dbPath); err == nil {
		if err := os.Rename(dbPath, backupPath); err != nil {
			return limited.n, fmt.Errorf("quasarha: stage existing db %s: %w", dbPath, err)
		}
		hadExisting = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return limited.n, fmt.Errorf("quasarha: stat existing db %s: %w", dbPath, err)
	}

	if err := os.Rename(tmpPath, dbPath); err != nil {
		if hadExisting {
			_ = os.Rename(backupPath, dbPath)
		}
		return limited.n, fmt.Errorf("quasarha: atomic install ZapDB %s: %w", dbPath, err)
	}
	cleanup = false
	_ = os.RemoveAll(backupPath)
	return limited.n, nil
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

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
