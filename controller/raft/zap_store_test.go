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
	"path/filepath"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	"github.com/stretchr/testify/require"
)

func TestZapRaftStore(t *testing.T) {
	req := require.New(t)
	dir := filepath.Join(t.TempDir(), "raft.zap")

	store, err := NewZapRaftStore(dir)
	req.NoError(err)

	// Empty store checks.
	first, err := store.FirstIndex()
	req.NoError(err)
	req.Equal(uint64(0), first)

	last, err := store.LastIndex()
	req.NoError(err)
	req.Equal(uint64(0), last)

	var out raft.Log
	req.ErrorIs(store.GetLog(1, &out), raft.ErrLogNotFound)

	_, err = store.Get([]byte("missing"))
	req.EqualError(err, "not found")
	_, err = store.GetUint64([]byte("CurrentTerm"))
	req.EqualError(err, "not found")

	// Stable store operations.
	req.NoError(store.Set([]byte("LastVoteCand"), []byte("ctrl-1")))
	got, err := store.Get([]byte("LastVoteCand"))
	req.NoError(err)
	req.Equal([]byte("ctrl-1"), got)

	req.NoError(store.SetUint64([]byte("CurrentTerm"), 42))
	term, err := store.GetUint64([]byte("CurrentTerm"))
	req.NoError(err)
	req.Equal(uint64(42), term)

	// Log store operations.
	now := time.Now().UTC().Truncate(time.Nanosecond)
	logs := []*raft.Log{
		{Index: 1, Term: 1, Type: raft.LogCommand, Data: []byte("cmd-1"), Extensions: []byte("ext-1"), AppendedAt: now},
		{Index: 2, Term: 1, Type: raft.LogNoop, Data: nil},
		{Index: 3, Term: 2, Type: raft.LogConfiguration, Data: []byte("cfg-3")},
	}
	req.NoError(store.StoreLogs(logs))

	first, err = store.FirstIndex()
	req.NoError(err)
	req.Equal(uint64(1), first)

	last, err = store.LastIndex()
	req.NoError(err)
	req.Equal(uint64(3), last)

	req.NoError(store.GetLog(1, &out))
	req.Equal(uint64(1), out.Index)
	req.Equal(uint64(1), out.Term)
	req.Equal(raft.LogCommand, out.Type)
	req.Equal([]byte("cmd-1"), out.Data)
	req.Equal([]byte("ext-1"), out.Extensions)
	req.Equal(now.UnixNano(), out.AppendedAt.UnixNano())

	// DeleteRange [1, 2].
	req.NoError(store.DeleteRange(1, 2))
	req.ErrorIs(store.GetLog(1, &out), raft.ErrLogNotFound)
	req.ErrorIs(store.GetLog(2, &out), raft.ErrLogNotFound)
	req.NoError(store.GetLog(3, &out))
	req.Equal([]byte("cfg-3"), out.Data)

	first, err = store.FirstIndex()
	req.NoError(err)
	req.Equal(uint64(3), first)
	last, err = store.LastIndex()
	req.NoError(err)
	req.Equal(uint64(3), last)

	// Reopen and verify persistence.
	req.NoError(store.Close())
	store, err = NewZapRaftStore(dir)
	req.NoError(err)
	defer func() { _ = store.Close() }()

	term, err = store.GetUint64([]byte("CurrentTerm"))
	req.NoError(err)
	req.Equal(uint64(42), term)

	first, err = store.FirstIndex()
	req.NoError(err)
	req.Equal(uint64(3), first)
}
