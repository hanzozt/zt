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

package db

import (
	"fmt"

	"github.com/hanzozt/storage"
)

type appEnvKey string

const (
	RootBucket     = "zt"
	MetadataBucket = "metadata"
	FieldRaftIndex = "raftIndex"
	FieldClusterId = "clusterId"

	AppEnvKey = appEnvKey("AppEnvKey")
)

func Open(path string) (storage.Db, error) {
	db, err := storage.Open(path, RootBucket)
	if err != nil {
		return nil, err
	}

	err = db.Update(nil, func(ctx storage.MutateContext) error {
		_, err := ctx.Tx().CreateBucketIfNotExists([]byte(RootBucket))
		return err
	})

	if err != nil {
		return nil, err
	}

	return db, nil
}

func LoadCurrentRaftIndex(tx storage.Tx) uint64 {
	if raftBucket := storage.Path(tx, RootBucket, MetadataBucket); raftBucket != nil {
		if val := raftBucket.GetInt64(FieldRaftIndex); val != nil {
			return uint64(*val)
		}
	}
	return 0
}

func LoadClusterId(db storage.Db) (string, error) {
	var result string
	err := db.View(func(tx storage.Tx) error {
		raftBucket := storage.Path(tx, RootBucket, MetadataBucket)
		if raftBucket == nil {
			return nil
		}
		result = raftBucket.GetStringWithDefault(FieldClusterId, "")
		return nil
	})
	return result, err
}

func InitClusterId(db storage.Db, ctx storage.MutateContext, clusterId string) error {
	return db.Update(ctx, func(ctx storage.MutateContext) error {
		raftBucket := storage.GetOrCreatePath(ctx.Tx(), RootBucket, MetadataBucket)
		if raftBucket.HasError() {
			return raftBucket.Err
		}
		currentId := raftBucket.GetStringWithDefault(FieldClusterId, "")
		if currentId != "" {
			return fmt.Errorf("cluster id already initialized to %s", currentId)
		}
		raftBucket.SetString(FieldClusterId, clusterId, nil)
		return raftBucket.Err
	})
}
