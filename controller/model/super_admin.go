/*
Copyright Hanzo AI, Inc.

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
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/hanzozt/foundation/v2/stringz"
	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/db"
	"github.com/hanzozt/zt/v2/controller/fields"
	"github.com/michaelquigley/pfxlog"
	"github.com/sirupsen/logrus"
)

// AdminOrg is the IAM org whose members administer the network:
// SuperAdmin <=> the verified token's owner claim is AdminOrg.
const AdminOrg = "admin"

// SuperAdminPin names the one external JWT signer, as configured, and the keys
// of it whose tokens can make a SuperAdmin. A kid is only a name, so it is pinned
// with the issuer and key set that publish it.
type SuperAdminPin struct {
	SignerId string
	Issuer   string
	Jwks     string
	Kids     []string
}

// trusts reports whether issuer is the pinned signer, still as configured.
func (pin *SuperAdminPin) trusts(issuer TokenIssuer) bool {
	signer, ok := issuer.(*TokenIssuerExtJwt)
	if !ok {
		return false
	}
	have := signer.externalJwtSigner
	return have.Id == pin.SignerId && have.CertPem == nil &&
		stringz.OrEmpty(have.Issuer) == pin.Issuer && stringz.OrEmpty(have.JwksEndpoint) == pin.Jwks
}

var pinned atomic.Pointer[SuperAdminPin]

// PinSuperAdmin makes tokens of the pinned signer, signed by one of its pinned
// keys and owned by AdminOrg, the only way to administer the network. nil
// unpins.
func PinSuperAdmin(pin *SuperAdminPin) {
	if pin != nil {
		c := *pin
		c.Kids = slices.Clone(pin.Kids)
		pin = &c
	}
	pinned.Store(pin)
}

// SuperAdminPinned reports whether administration is decided by IAM tokens.
func SuperAdminPinned() bool {
	return pinned.Load() != nil
}

// IsAdmin reports whether identity administers the network in a session whose
// SuperAdmin token expires at adminUntil. Unpinned, the identity's flags
// decide. Pinned, both the flag and a live SuperAdmin token are required, so a
// session opened any other way never inherits the flag another login set.
func IsAdmin(identity *Identity, adminUntil time.Time) bool {
	if !SuperAdminPinned() {
		return identity.IsAdmin || identity.IsDefaultAdmin
	}
	return identity.IsAdmin && time.Now().Before(adminUntil)
}

// superAdminUntil is the one SuperAdmin predicate, over an already verified
// token. It returns the token's expiry for a SuperAdmin and zero for anyone
// else.
func superAdminUntil(result *TokenVerificationResult) time.Time {
	pin := pinned.Load()
	if pin == nil || !pin.trusts(result.TokenIssuer) {
		return time.Time{}
	}
	owner, _ := result.Claims["owner"].(string)
	kid, _ := result.Token.Header["kid"].(string)
	if owner != AdminOrg || !slices.Contains(pin.Kids, kid) {
		return time.Time{}
	}
	exp, err := jwt.MapClaims(result.Claims).GetExpirationTime()
	if err != nil || exp == nil {
		return time.Time{}
	}
	return exp.Time
}

// converge brings the identity of a verified login on the pinned signer in line
// with its token: a SuperAdmin without an identity gets one, keyed by the
// token's subject, and an existing identity's admin flag becomes what the token
// says.
func converge(env Env, result *TokenVerificationResult, adminUntil time.Time, remoteAddr string) error {
	pin := pinned.Load()
	if pin == nil || !pin.trusts(result.TokenIssuer) {
		return nil
	}

	sub := result.IdClaimValue
	if sub == "" {
		return fmt.Errorf("token carries no subject")
	}

	isAdmin := !adminUntil.IsZero()
	identities := env.GetManagers().Identity

	identity, err := identities.ReadByExternalId(sub)
	if err != nil {
		return err
	}

	ctx := change.New().SetSourceType("ext-jwt").SetSourceRemote(remoteAddr).
		SetChangeAuthorType(change.AuthorTypeController).SetChangeAuthorSubject(sub)
	audit := pfxlog.Logger().WithFields(logrus.Fields{"audit": "admin", "sub": sub, "remoteAddr": remoteAddr})

	if identity == nil {
		if !isAdmin {
			return nil
		}
		name, _ := result.Claims["name"].(string)
		identity = &Identity{
			Name:           fmt.Sprintf("%s/%s (%s)", AdminOrg, name, sub),
			IdentityTypeId: db.DefaultIdentityType,
			IsAdmin:        true,
			ExternalId:     &sub,
			AuthPolicyId:   pin.SignerId,
		}
		if err := identities.Create(identity, ctx); err != nil {
			// A concurrent first login of the same subject won the create.
			if existing, readErr := identities.ReadByExternalId(sub); readErr == nil && existing != nil {
				return nil
			}
			return fmt.Errorf("could not provision SuperAdmin identity: %w", err)
		}
		audit.WithField("identityId", identity.Id).Info("provisioned SuperAdmin identity")
		return nil
	}

	if identity.IsAdmin == isAdmin {
		return nil
	}
	identity.IsAdmin = isAdmin
	if err := identities.Update(identity, fields.UpdatedFieldsMap{db.FieldIdentityIsAdmin: struct{}{}}, ctx); err != nil {
		return fmt.Errorf("could not set admin flag from token: %w", err)
	}
	audit.WithFields(logrus.Fields{"identityId": identity.Id, "isAdmin": isAdmin}).Info("set admin flag from token")
	return nil
}
