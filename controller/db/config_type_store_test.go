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
	"github.com/hanzozt/storage"
	"fmt"
	"testing"
	"time"

	"github.com/hanzozt/storage/storagetest"
	"github.com/hanzozt/zt/v2/common/eid"
)

func Test_ConfigTypeStore(t *testing.T) {
	ctx := NewTestContext(t)
	defer ctx.Cleanup()
	ctx.Init()

	t.Run("test config type CRUD", ctx.testConfigTypeCrud)
}

func (ctx *TestContext) testConfigTypeCrud(*testing.T) {
	ctx.CleanupAll()

	configType := newConfigType("")
	err := storagetest.Create(ctx, configType)
	ctx.EqualError(err, "index on configTypes.name does not allow null or empty values")

	configType = newConfigType(eid.New())
	storagetest.RequireCreate(ctx, configType)
	storagetest.ValidateBaseline(ctx, configType)

	err = ctx.GetDb().View(func(tx storage.Tx) error {
		testConfigType, err := ctx.stores.ConfigType.LoadOneByName(tx, configType.Name)
		ctx.NoError(err)
		ctx.NotNil(testConfigType)
		ctx.Equal(configType.Name, testConfigType.Name)

		return nil
	})
	ctx.NoError(err)

	time.Sleep(10 * time.Millisecond) // ensure updated time is different than created time
	configType.Name = eid.New()
	storagetest.RequireUpdate(ctx, configType)
	storagetest.ValidateUpdated(ctx, configType)

	config := newConfig(eid.New(), configType.Id, map[string]interface{}{
		"dnsHostname": "ssh.yourcompany.com",
		"port":        int64(22),
	})
	storagetest.RequireCreate(ctx, config)

	err = ctx.GetDb().View(func(tx storage.Tx) error {
		ids := ctx.stores.ConfigType.GetRelatedEntitiesIdList(tx, configType.Id, EntityTypeConfigs)
		ctx.Equal([]string{config.Id}, ids)
		return nil
	})
	ctx.NoError(err)

	err = storagetest.Delete(ctx, configType)
	ctx.EqualError(err, fmt.Sprintf("cannot delete config type %v, as configs of that type exist", configType.Id))

	storagetest.RequireDelete(ctx, config)
	storagetest.RequireDelete(ctx, configType)
}
