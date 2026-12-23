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
	"github.com/hanzozt/zt/v2/controller/raft/mesh"
	"github.com/michaelquigley/pfxlog"
)

type ConnectHandler struct {
	identity identity.Identity
	network  *network.Network
	hasMesh  bool // the controller runs a raft mesh and so has controller peers
}

func NewConnectHandler(identity identity.Identity, network *network.Network, hasMesh bool) *ConnectHandler {
	return &ConnectHandler{
		identity: identity,
		network:  network,
		hasMesh:  hasMesh,
	}
}

// HandleConnection runs before an underlay is accepted. TLS only proves possession of
// certificates[0], so that is the one certificate that identifies the dialer.
func (self *ConnectHandler) HandleConnection(hello *channel.Hello, certificates []*x509.Certificate) error {
	id := hello.IdToken

	log := pfxlog.Logger().WithField("routerId", id)

	if len(certificates) == 0 {
		return fmt.Errorf("no certificates provided, unable to verify dialer, routerId: %v", id)
	}

	leaf := certificates[0]
	if leaf.IsCA {
		return fmt.Errorf("dialer presented a CA certificate, routerId: %v", id)
	}

	opts := x509.VerifyOptions{
		Roots:         self.identity.ServerTLSConfig().RootCAs,
		Intermediates: x509.NewCertPool(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	for _, cert := range certificates[1:] {
		opts.Intermediates.AddCert(cert)
	}

	if _, err := leaf.Verify(opts); err != nil {
		log.WithError(err).Error("unable to verify dialer certificate")
		return err
	}

	// the underlay dispatcher hands this type to the mesh, so only a controller may claim it
	if self.hasMesh && string(hello.Headers[channel.TypeHeader]) == mesh.ChannelTypeMesh {
		if _, err := mesh.ExtractSpiffeId(certificates); err != nil {
			log.WithError(err).Error("mesh connection refused")
			return err
		}
		return nil
	}

	fingerprint := fmt.Sprintf("%x", sha1.Sum(leaf.Raw))

	r, err := self.network.GetRouter(id)
	if err != nil {
		log.Error("unknown/unenrolled router")
		return fmt.Errorf("unknown/unenrolled router, routerId: %v", id)
	}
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
		return fmt.Errorf("router disabled, routerId: %v", id)
	}

	// An additional underlay of a grouped channel is not a new connection. The multi listener
	// only attaches it to an existing channel with a matching group secret, or closes it.
	headers := channel.Headers(hello.Headers)
	isGrouped, _ := headers.GetBoolHeader(channel.IsGroupedHeader)
	isFirst, _ := headers.GetBoolHeader(channel.IsFirstGroupConnection)
	if isGrouped && !isFirst {
		return nil
	}

	if router := self.network.GetConnectedRouter(id); router != nil {
		if time.Since(router.ConnectTime) < self.network.GetOptions().RouterConnectChurnLimit {
			log.WithField("routerName", router.Name).Error("router already connected and churn threshold not met")
			return fmt.Errorf("router already connected id: %s, name: %s", id, router.Name)
		}
		log.WithField("routerName", router.Name).Warn("router already connected, but churn threshold met. replacing connection")
	}

	return nil
}
