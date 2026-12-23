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

package handler_ctrl

import (
	"crypto/sha1"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/identity"
	"github.com/hanzozt/zt/v2/controller/network"
	"github.com/michaelquigley/pfxlog"
)

type ConnectHandler struct {
	identity identity.Identity
	network  *network.Network
}

func NewConnectHandler(identity identity.Identity, network *network.Network) *ConnectHandler {
	return &ConnectHandler{
		identity: identity,
		network:  network,
	}
}

func (self *ConnectHandler) HandleConnection(hello *channel.Hello, certificates []*x509.Certificate) error {
	if _, found := hello.Headers[channel.TypeHeader]; found {
		return nil
	}

	id := hello.IdToken

	log := pfxlog.Logger().WithField("routerId", id)

	// verify cert chain
	if len(certificates) == 0 {
		return fmt.Errorf("no certificates provided, unable to verify dialer, routerId: %v", id)
	}

	config := self.identity.ServerTLSConfig()

	opts := x509.VerifyOptions{
		Roots:         config.RootCAs,
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	// TLS proves possession of the leaf only. Every other presented
	// certificate is an untrusted intermediate, never an identity.
	for _, cert := range certificates[1:] {
		opts.Intermediates.AddCert(cert)
	}
	leaf := certificates[0]
	if _, err := leaf.Verify(opts); err != nil {
		return fmt.Errorf("router certificate does not verify, routerId: %v: %w", id, err)
	}
	fingerprint := fmt.Sprintf("%x", sha1.Sum(leaf.Raw))
	log.Debugf("peer certificate fingerprint [%s], common name [%s]", fingerprint, leaf.Subject.CommonName)

	if router := self.network.GetConnectedRouter(id); router != nil {
		if time.Since(router.ConnectTime) < self.network.GetOptions().RouterConnectChurnLimit {
			log.WithField("routerName", router.Name).Error("router already connected and churn threshold not met")
			return fmt.Errorf("router already connected id: %s, name: %s", id, router.Name)
		}
		log.WithField("routerName", router.Name).Warn("router already connected, but churn threshold met. replacing connection")
	}

	if r, err := self.network.GetRouter(id); err == nil {
		if r.Fingerprint == nil {
			log.Error("router enrollment incomplete")
			return fmt.Errorf("router enrollment incomplete, routerId: %v", id)
		}
		if *r.Fingerprint != fingerprint {
			log.WithField("fp", *r.Fingerprint).WithField("givenFp", fingerprint).Error("router fingerprint mismatch")
			return fmt.Errorf("incorrect fingerprint/unenrolled router, routerId: %v, given fingerprint: %v", id, fingerprint)
		}
		if r.Disabled {
			log.Error("router disabled")
			return fmt.Errorf("router disabld, routerId: %v", id)
		}
	} else {
		log.Error("unknown/unenrolled router")
		return fmt.Errorf("unknown/unenrolled router, routerId: %v", id)
	}

	return nil
}
