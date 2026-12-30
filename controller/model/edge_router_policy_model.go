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

package model

import (
	"github.com/hanzozt/storage"
	"github.com/hanzozt/zt/v2/controller/db"
	"github.com/hanzozt/zt/v2/controller/models"
)

type EdgeRouterPolicy struct {
	models.BaseEntity
	Name            string
	Semantic        string
	IdentityRoles   []string
	EdgeRouterRoles []string
}

func (entity *EdgeRouterPolicy) toBoltEntity() (*db.EdgeRouterPolicy, error) {
	return &db.EdgeRouterPolicy{
		BaseExtEntity:   *storage.NewExtEntity(entity.Id, entity.Tags),
		Name:            entity.Name,
		Semantic:        entity.Semantic,
		IdentityRoles:   entity.IdentityRoles,
		EdgeRouterRoles: entity.EdgeRouterRoles,
	}, nil
}

func (entity *EdgeRouterPolicy) toBoltEntityForCreate(storage.Tx, Env) (*db.EdgeRouterPolicy, error) {
	return entity.toBoltEntity()
}

func (entity *EdgeRouterPolicy) toBoltEntityForUpdate(storage.Tx, Env, storage.FieldChecker) (*db.EdgeRouterPolicy, error) {
	return entity.toBoltEntity()
}

func (entity *EdgeRouterPolicy) fillFrom(_ Env, _ storage.Tx, boltEdgeRouterPolicy *db.EdgeRouterPolicy) error {
	entity.FillCommon(boltEdgeRouterPolicy)
	entity.Name = boltEdgeRouterPolicy.Name
	entity.Semantic = boltEdgeRouterPolicy.Semantic
	entity.EdgeRouterRoles = boltEdgeRouterPolicy.EdgeRouterRoles
	entity.IdentityRoles = boltEdgeRouterPolicy.IdentityRoles
	return nil
}
