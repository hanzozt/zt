// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package model

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/hanzozt/jwks"
	"github.com/hanzozt/storage"
	"github.com/hanzozt/zt/v2/controller/db"
	"github.com/michaelquigley/pfxlog"
)

var (
	// JwksSavedFor is how long after it was saved a key set may verify a token
	// where it was read back, after a restart or a signer update, and none has
	// been fetched since. A key withdrawn while the issuer cannot be reached goes
	// on working for as long; past it nobody is admitted until a fetch succeeds.
	JwksSavedFor = 24 * time.Hour

	// jwksSaveAgain is how old an unchanged saved set gets before a fetch
	// that confirms it renews its date.
	jwksSaveAgain = time.Hour
)

const (
	jwksSavedBucket   = "jwksKeys"
	jwksSavedIssuer   = "issuer"
	jwksSavedEndpoint = "endpoint"
	jwksSavedAt       = "fetchedAt"
	jwksSavedKeys     = "keys"
)

// jwksFetch is one fetch in progress. err is readable once done is closed.
type jwksFetch struct {
	first bool // the first this process makes for the signer
	done  chan struct{}
	err   error
}

// resolveJwks brings the key set up to date. One caller fetches, without the
// lock, so that a slow issuer holds up nobody who already has the key: a
// caller with keys goes on with them, a caller that needs a new one waits for
// the fetch in progress. Every caller waits for the first fetch, so that saved
// keys are used only once it has failed. A fetch that fails keeps the last good
// set.
func (r *TokenIssuerExtJwt) resolveJwks(force bool) error {
	r.Lock()
	if fetch := r.fetch; fetch != nil {
		known := len(r.kidToPubKey) != 0 && !r.ended()
		r.Unlock()
		if known && !force && !fetch.first {
			return nil
		}
		<-fetch.done
		return fetch.err
	}
	if !r.jwksLastRequest.IsZero() {
		age := time.Since(r.jwksLastRequest)
		if age < JwksRefetchAfter || (age < JwksCacheFor && !force) {
			r.Unlock()
			return nil
		}
	}
	fetch := &jwksFetch{
		first: r.jwksLastRequest.IsZero(),
		done:  make(chan struct{}),
		err:   errors.New("the JWKS fetch did not finish"),
	}
	r.fetch = fetch
	r.jwksLastRequest = time.Now()
	r.Unlock()

	var set *jwks.Response
	var keys map[string]IssuerPublicKey
	var raw []byte
	defer func() {
		r.Lock()
		if fetch.err == nil {
			// The fetched set replaces the cached one, so a key the issuer
			// withdraws stops verifying. An empty set withdraws every key.
			r.kidToPubKey = keys
			r.jwksResponse = set
			r.savedUntil = time.Time{}
		}
		r.fetch = nil
		r.Unlock()
		close(fetch.done)
		if fetch.err == nil && r.saved != nil {
			go r.saved.save(r.externalJwtSigner, raw)
		}
	}()

	set, raw, err := r.jwksResolver.Get(*r.externalJwtSigner.JwksEndpoint)
	if err != nil {
		fetch.err = fmt.Errorf("could not resolve jwks endpoint: %w", err)
		return fetch.err
	}
	keys, fetch.err = jwksPublicKeys(set)
	return fetch.err
}

// useSaved starts the signer on the key set saved before the last restart, if
// one is still good. The first token to verify fetches a fresh set all the
// same; the saved one serves only when that fetch fails, and no longer than
// JwksSavedFor after it was saved.
func (r *TokenIssuerExtJwt) useSaved() bool {
	if r.saved == nil || r.externalJwtSigner.CertPem != nil || r.externalJwtSigner.JwksEndpoint == nil {
		return false
	}
	set, until, err := r.saved.load(r.externalJwtSigner)
	if err != nil {
		pfxlog.Logger().WithError(err).WithField("name", r.externalJwtSigner.Name).Warn("could not use the saved signer keys")
		return false
	}
	if set == nil {
		return false
	}
	keys, err := jwksPublicKeys(set)
	if err != nil || len(keys) == 0 {
		return false
	}
	r.Lock()
	defer r.Unlock()
	r.kidToPubKey = keys
	r.jwksResponse = set
	r.savedUntil = until
	return true
}

// ended reports that the keys held are a saved set past its end. The caller
// holds the lock.
func (r *TokenIssuerExtJwt) ended() bool {
	return !r.savedUntil.IsZero() && time.Now().After(r.savedUntil)
}

// jwksPublicKeys reads the usable keys of a set by key id. Keys of a kind not
// accepted here are skipped, and it is an error when that leaves none.
func jwksPublicKeys(set *jwks.Response) (map[string]IssuerPublicKey, error) {
	keys := map[string]IssuerPublicKey{}
	var lastKeyErr error

	for _, key := range set.Keys {
		//if we have an x509chain the first must be the signing key
		if len(key.X509Chain) != 0 {
			// x5c is the only attribute with padding according to
			// RFC 7517 Section-4.7 "x5c" (X.509 Certificate Chain) Parameter
			x509Der, err := base64.StdEncoding.DecodeString(key.X509Chain[0])
			if err != nil {
				return nil, fmt.Errorf("could not parse JWKS keys: %v", err)
			}

			certs, err := x509.ParseCertificates(x509Der)
			if err != nil {
				return nil, fmt.Errorf("could not parse JWKS DER as x509: %v", err)
			}
			if len(certs) == 0 {
				return nil, fmt.Errorf("no ceritficates parsed")
			}

			if err := rejectP256PublicKey(certs[0].PublicKey); err != nil {
				lastKeyErr = err
				pfxlog.Logger().WithError(err).WithField("kid", key.KeyId).Warn("skipping rejected JWKS x5c key")
				continue
			}

			keys[key.KeyId] = IssuerPublicKey{
				PubKey: certs[0].PublicKey,
				Chain:  certs,
			}
			continue
		}

		//else the key properties are the only way to construct the public key
		k, err := jwkToPublicKey(key)
		if err != nil {
			lastKeyErr = err
			pfxlog.Logger().WithError(err).WithFields(map[string]any{
				"kid": key.KeyId,
				"kty": key.KeyType,
				"alg": key.Algorithm,
			}).Warn("skipping unsupported JWKS key")
			continue
		}
		keys[key.KeyId] = IssuerPublicKey{PubKey: k}
	}

	if len(keys) == 0 && lastKeyErr != nil {
		return nil, lastKeyErr
	}
	return keys, nil
}

// savedJwks keeps each signer's last good key set in the controller database,
// beside the signer it belongs to. It therefore travels in every snapshot: a
// controller that takes over can verify tokens before it reaches the issuer.
type savedJwks struct {
	db storage.Db
}

// load returns the signer's saved set and when it ends, or nil when there is
// none it may use: the set must come from the same issuer and address and be
// recent enough.
func (s *savedJwks) load(signer *db.ExternalJwtSigner) (*jwks.Response, time.Time, error) {
	var set *jwks.Response
	var until time.Time
	err := s.db.View(func(tx storage.Tx) error {
		b := storage.Path(tx, db.RootBucket, jwksSavedBucket, signer.Id)
		if b == nil || !savedFor(b, signer) {
			return nil
		}
		at := b.GetTime(jwksSavedAt)
		if at == nil || time.Since(*at) > JwksSavedFor || time.Until(*at) > time.Minute {
			return nil
		}
		raw := b.GetString(jwksSavedKeys)
		if raw == nil {
			return nil
		}
		parsed := &jwks.Response{}
		if err := json.Unmarshal([]byte(*raw), parsed); err != nil {
			return err
		}
		set, until = parsed, at.Add(JwksSavedFor)
		return nil
	})
	return set, until, err
}

// save stores a set that was just fetched. An unchanged set is written again
// only once its date is jwksSaveAgain old. A save that fails leaves the set
// saved before, and the next successful fetch saves again. Until one does, a key
// withdrawn since may work for up to JwksSavedFor after that last save, if the
// issuer cannot be reached after a restart or a signer update.
func (s *savedJwks) save(signer *db.ExternalJwtSigner, raw []byte) {
	if signer.Id == "" || signer.Issuer == nil || signer.JwksEndpoint == nil {
		return
	}
	now := time.Now()
	current := false
	err := s.db.View(func(tx storage.Tx) error {
		if b := storage.Path(tx, db.RootBucket, jwksSavedBucket, signer.Id); b != nil && savedFor(b, signer) {
			at, keys := b.GetTime(jwksSavedAt), b.GetString(jwksSavedKeys)
			current = at != nil && keys != nil && *keys == string(raw) && now.Sub(*at) < jwksSaveAgain
		}
		return nil
	})
	if err == nil && !current {
		err = s.db.Update(nil, func(ctx storage.MutateContext) error {
			b := storage.GetOrCreatePath(ctx.Tx(), db.RootBucket, jwksSavedBucket, signer.Id)
			b.SetString(jwksSavedIssuer, *signer.Issuer, nil)
			b.SetString(jwksSavedEndpoint, *signer.JwksEndpoint, nil)
			b.SetTime(jwksSavedAt, now, nil)
			b.SetString(jwksSavedKeys, string(raw), nil)
			return b.GetError()
		})
	}
	if err != nil {
		pfxlog.Logger().WithError(err).WithField("name", signer.Name).Warn("could not save the signer keys")
	}
}

// remove forgets a deleted signer's keys.
func (s *savedJwks) remove(id string) {
	err := s.db.Update(nil, func(ctx storage.MutateContext) error {
		b := storage.Path(ctx.Tx(), db.RootBucket, jwksSavedBucket)
		if b == nil || b.GetBucket(id) == nil {
			return nil
		}
		b.DeleteEntity(id)
		return b.GetError()
	})
	if err != nil {
		pfxlog.Logger().WithError(err).WithField("id", id).Warn("could not remove the saved signer keys")
	}
}

func savedFor(b *storage.TypedBucket, signer *db.ExternalJwtSigner) bool {
	issuer, endpoint := b.GetString(jwksSavedIssuer), b.GetString(jwksSavedEndpoint)
	return issuer != nil && signer.Issuer != nil && *issuer == *signer.Issuer &&
		endpoint != nil && signer.JwksEndpoint != nil && *endpoint == *signer.JwksEndpoint
}
