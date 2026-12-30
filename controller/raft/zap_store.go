/*
	Copyright NetFoundry Inc.

	Licensed under the Apache License, Version 2.0 (the "License");
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
	See the License for the specific language governing permissions and
	limitations under the License.
*/

package raft

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/hashicorp/raft"
	"lux.network/zapdb"
)

const (
	raftPrefixLog    byte = 0x01
	raftPrefixStable byte = 0x02
)

// ErrKeyNotFound matches HashiCorp Raft's required "not found" error string for
// StableStore.Get and StableStore.GetUint64 misses.
var ErrKeyNotFound = errors.New("not found")

// ZapRaftStore implements raft.LogStore and raft.StableStore backed natively
// by lux.network/zapdb with synchronous WAL durability.
type ZapRaftStore struct {
	db *zapdb.DB
}

var (
	_ raft.LogStore    = (*ZapRaftStore)(nil)
	_ raft.StableStore = (*ZapRaftStore)(nil)
)

// NewZapRaftStore opens (or creates) a durable ZapDB-backed Raft log and
// stable store at dirPath.
func NewZapRaftStore(dirPath string) (*ZapRaftStore, error) {
	if err := os.MkdirAll(dirPath, 0700); err != nil {
		return nil, fmt.Errorf("failed to create raft zapdb directory [%s]: %w", dirPath, err)
	}
	opt := zapdb.DefaultOptions(dirPath).
		WithLogger(nil).
		WithSyncWrites(true)

	db, err := zapdb.Open(opt)
	if err != nil {
		return nil, fmt.Errorf("failed to open raft zapdb [%s]: %w", dirPath, err)
	}
	return &ZapRaftStore{db: db}, nil
}

// Close closes the underlying ZapDB instance.
func (s *ZapRaftStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func raftLogKey(index uint64) []byte {
	k := make([]byte, 9)
	k[0] = raftPrefixLog
	binary.BigEndian.PutUint64(k[1:9], index)
	return k
}

func raftStableKey(key []byte) []byte {
	k := make([]byte, 1+len(key))
	k[0] = raftPrefixStable
	copy(k[1:], key)
	return k
}

func encodeRaftLog(l *raft.Log) []byte {
	// Format: Index(8) | Term(8) | Type(1) | DataLen(4) | Data | ExtLen(4) | Ext | AppendedAtUnixNano(8)
	buf := make([]byte, 8+8+1+4+len(l.Data)+4+len(l.Extensions)+8)
	off := 0
	binary.BigEndian.PutUint64(buf[off:off+8], l.Index)
	off += 8
	binary.BigEndian.PutUint64(buf[off:off+8], l.Term)
	off += 8
	buf[off] = byte(l.Type)
	off++
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(l.Data)))
	off += 4
	copy(buf[off:off+len(l.Data)], l.Data)
	off += len(l.Data)
	binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(l.Extensions)))
	off += 4
	copy(buf[off:off+len(l.Extensions)], l.Extensions)
	off += len(l.Extensions)
	if !l.AppendedAt.IsZero() {
		binary.BigEndian.PutUint64(buf[off:off+8], uint64(l.AppendedAt.UnixNano()))
	}
	return buf
}

func decodeRaftLog(buf []byte, out *raft.Log) error {
	if len(buf) < 8+8+1+4+4+8 {
		return fmt.Errorf("corrupt raft log entry: short buffer (%d bytes)", len(buf))
	}
	off := 0
	out.Index = binary.BigEndian.Uint64(buf[off : off+8])
	off += 8
	out.Term = binary.BigEndian.Uint64(buf[off : off+8])
	off += 8
	out.Type = raft.LogType(buf[off])
	off++

	dataLen := int(binary.BigEndian.Uint32(buf[off : off+4]))
	off += 4
	if off+dataLen+4 > len(buf) {
		return fmt.Errorf("corrupt raft log entry: invalid data length %d", dataLen)
	}
	if dataLen > 0 {
		out.Data = make([]byte, dataLen)
		copy(out.Data, buf[off:off+dataLen])
	} else {
		out.Data = nil
	}
	off += dataLen

	extLen := int(binary.BigEndian.Uint32(buf[off : off+4]))
	off += 4
	if off+extLen+8 > len(buf) {
		return fmt.Errorf("corrupt raft log entry: invalid extensions length %d", extLen)
	}
	if extLen > 0 {
		out.Extensions = make([]byte, extLen)
		copy(out.Extensions, buf[off:off+extLen])
	} else {
		out.Extensions = nil
	}
	off += extLen

	if nano := int64(binary.BigEndian.Uint64(buf[off : off+8])); nano != 0 {
		out.AppendedAt = time.Unix(0, nano)
	} else {
		out.AppendedAt = time.Time{}
	}
	return nil
}

// FirstIndex returns the first written Raft log index, or 0 if empty.
func (s *ZapRaftStore) FirstIndex() (uint64, error) {
	var idx uint64
	err := s.db.View(func(txn *zapdb.Txn) error {
		prefix := []byte{raftPrefixLog}
		opt := zapdb.DefaultIteratorOptions
		opt.Prefix = prefix
		opt.PrefetchValues = false
		it := txn.NewIterator(opt)
		defer it.Close()

		it.Rewind()
		if it.ValidForPrefix(prefix) {
			k := it.Item().Key()
			if len(k) == 9 {
				idx = binary.BigEndian.Uint64(k[1:9])
			}
		}
		return nil
	})
	return idx, err
}

// LastIndex returns the last written Raft log index, or 0 if empty.
func (s *ZapRaftStore) LastIndex() (uint64, error) {
	var idx uint64
	err := s.db.View(func(txn *zapdb.Txn) error {
		prefix := []byte{raftPrefixLog}
		opt := zapdb.DefaultIteratorOptions
		opt.Prefix = prefix
		opt.Reverse = true
		opt.PrefetchValues = false
		it := txn.NewIterator(opt)
		defer it.Close()

		it.Seek([]byte{raftPrefixStable})
		if it.ValidForPrefix(prefix) {
			k := it.Item().Key()
			if len(k) == 9 {
				idx = binary.BigEndian.Uint64(k[1:9])
			}
		}
		return nil
	})
	return idx, err
}

// GetLog fetches the Raft log entry at index into out.
func (s *ZapRaftStore) GetLog(index uint64, out *raft.Log) error {
	return s.db.View(func(txn *zapdb.Txn) error {
		item, err := txn.Get(raftLogKey(index))
		if errors.Is(err, zapdb.ErrKeyNotFound) {
			return raft.ErrLogNotFound
		}
		if err != nil {
			return err
		}
		return item.Value(func(val []byte) error {
			return decodeRaftLog(val, out)
		})
	})
}

// StoreLog stores a single Raft log entry durably.
func (s *ZapRaftStore) StoreLog(log *raft.Log) error {
	return s.StoreLogs([]*raft.Log{log})
}

// StoreLogs stores a batch of Raft log entries atomically.
func (s *ZapRaftStore) StoreLogs(logs []*raft.Log) error {
	return s.db.Update(func(txn *zapdb.Txn) error {
		for _, l := range logs {
			if err := txn.Set(raftLogKey(l.Index), encodeRaftLog(l)); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteRange deletes all Raft log entries in the inclusive range [min, max].
func (s *ZapRaftStore) DeleteRange(min, max uint64) error {
	if min > max {
		return nil
	}
	var keysToDelete [][]byte
	err := s.db.View(func(txn *zapdb.Txn) error {
		prefix := []byte{raftPrefixLog}
		opt := zapdb.DefaultIteratorOptions
		opt.Prefix = prefix
		opt.PrefetchValues = false
		it := txn.NewIterator(opt)
		defer it.Close()

		for it.Seek(raftLogKey(min)); it.ValidForPrefix(prefix); it.Next() {
			k := it.Item().Key()
			if len(k) != 9 {
				continue
			}
			idx := binary.BigEndian.Uint64(k[1:9])
			if idx > max {
				break
			}
			keysToDelete = append(keysToDelete, it.Item().KeyCopy(nil))
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(keysToDelete) == 0 {
		return nil
	}

	wb := s.db.NewWriteBatch()
	defer wb.Cancel()
	for _, k := range keysToDelete {
		if err := wb.Delete(k); err != nil {
			return err
		}
	}
	return wb.Flush()
}

// Set stores a key-value pair in the Raft stable store.
func (s *ZapRaftStore) Set(key, val []byte) error {
	return s.db.Update(func(txn *zapdb.Txn) error {
		return txn.Set(raftStableKey(key), val)
	})
}

// Get retrieves a key from the Raft stable store.
func (s *ZapRaftStore) Get(key []byte) ([]byte, error) {
	var out []byte
	err := s.db.View(func(txn *zapdb.Txn) error {
		item, err := txn.Get(raftStableKey(key))
		if errors.Is(err, zapdb.ErrKeyNotFound) {
			return ErrKeyNotFound
		}
		if err != nil {
			return err
		}
		out, err = item.ValueCopy(nil)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SetUint64 stores a big-endian uint64 in the Raft stable store.
func (s *ZapRaftStore) SetUint64(key []byte, val uint64) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], val)
	return s.Set(key, buf[:])
}

// GetUint64 retrieves a big-endian uint64 from the Raft stable store.
func (s *ZapRaftStore) GetUint64(key []byte) (uint64, error) {
	val, err := s.Get(key)
	if err != nil {
		return 0, err
	}
	if len(val) != 8 {
		return 0, fmt.Errorf("corrupt uint64 stable value for key %q: len %d", string(key), len(val))
	}
	return binary.BigEndian.Uint64(val), nil
}
