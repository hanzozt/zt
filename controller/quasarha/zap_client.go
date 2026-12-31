// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Native hanzod Pure-PQ binary ZAP v2 framing constants (1-to-1 with daemon/src/ha/quasar_zap.rs).
const (
	zapWireVersion2      uint16 = 2
	zapHeaderSize               = 16
	zapMaxNodeIDLen             = 60
	zapCorrelatedHdrSize        = 8
	zapReqFlagReq        uint32 = 1
	zapReqFlagResp       uint32 = 2
	zapMaxFrameSize             = 64 * 1024 * 1024
)

var (
	ErrSnapshotNotFound = errors.New("quasarha: snapshot not found")
	ErrPurePQRequired   = errors.New("quasarha: Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65) required")
)

// SnapshotStore abstracts linearizable binary read/write of ZT controller
// snapshot keys in hanzod's Quasar BFT finalized store over pure binary ZAP.
type SnapshotStore interface {
	Get(ctx context.Context, path string) ([]byte, error)
	Put(ctx context.Context, path string, data []byte) error
	// GetTree reads the tree store, where a BoltDB snapshot may still be.
	GetTree(ctx context.Context, path string) ([]byte, error)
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

// --- Pure Binary ZAP v2 Frame Codecs (1-to-1 with daemon/src/ha/quasar_zap.rs) ---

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
	relOff := int(binary.LittleEndian.Uint32(raw[rootOff : rootOff+4]))
	plen := int(binary.LittleEndian.Uint32(raw[rootOff+4 : rootOff+8]))
	if plen == 0 {
		return op, nil, true
	}
	start := rootOff + relOff
	if start < rootOff || start+plen > totalSz {
		return 0, nil, false
	}
	out := make([]byte, plen)
	copy(out, raw[start:start+plen])
	return op, out, true
}

func wrapZAPCorrelated(corrID, flag uint32, inner []byte) []byte {
	out := make([]byte, zapCorrelatedHdrSize+len(inner))
	binary.LittleEndian.PutUint32(out[0:4], corrID)
	binary.LittleEndian.PutUint32(out[4:8], flag)
	copy(out[zapCorrelatedHdrSize:], inner)
	return out
}

func unwrapZAPCorrelated(raw []byte) (uint32, uint32, []byte, bool) {
	if len(raw) < zapCorrelatedHdrSize+zapHeaderSize {
		return 0, 0, nil, false
	}
	corrID := binary.LittleEndian.Uint32(raw[0:4])
	flag := binary.LittleEndian.Uint32(raw[4:8])
	if flag != zapReqFlagReq && flag != zapReqFlagResp {
		return 0, 0, nil, false
	}
	if string(raw[zapCorrelatedHdrSize:zapCorrelatedHdrSize+4]) != "ZAP\x00" {
		return 0, 0, nil, false
	}
	return corrID, flag, raw[zapCorrelatedHdrSize:], true
}
