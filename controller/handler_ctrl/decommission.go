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
	"fmt"

	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/zt/v2/common/handler_common"
	"github.com/hanzozt/zt/v2/common/pb/ctrl_pb"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/network"
	"github.com/michaelquigley/pfxlog"
)

// decommissionTag is set on a router by an admin, through the management API.
const decommissionTag = "hanzo.ai/decommission"

type decommissionRouterHandler struct {
	baseHandler
}

func newDecommissionRouterHandler(router *model.Router, network *network.Network) *decommissionRouterHandler {
	return &decommissionRouterHandler{
		baseHandler: baseHandler{
			router:  router,
			network: network,
		},
	}
}

func (self *decommissionRouterHandler) ContentType() int32 {
	return int32(ctrl_pb.ContentType_DecommissionRouterRequestType)
}

func (self *decommissionRouterHandler) HandleReceive(msg *channel.Message, ch channel.Channel) {
	go self.decommission(msg, ch)
}

// decommission deletes the router only if the channel still proves the router's current
// enrollment and an admin has approved it by tagging the router.
func (self *decommissionRouterHandler) decommission(msg *channel.Message, ch channel.Channel) {
	fingerprint := ""
	if certs := ch.Underlay().Certificates(); len(certs) > 0 {
		fingerprint = fmt.Sprintf("%x", sha1.Sum(certs[0].Raw))
	}

	log := pfxlog.ContextLogger(ch.Label()).Entry.
		WithField("routerId", self.router.Id).
		WithField("fingerprint", fingerprint).
		WithField("audit", true)

	refuse := func(reason string) {
		handler_common.SendFailure(msg, ch, reason)
		log.WithField("reason", reason).Error("router decommission refused")
	}

	router, err := self.network.GetReloadedRouter(self.router.Id)
	if err != nil {
		refuse(err.Error())
		return
	}
	if router.Fingerprint == nil || *router.Fingerprint != fingerprint {
		refuse("certificate does not match the router's current fingerprint")
		return
	}
	if router.Tags[decommissionTag] != "approved" {
		refuse("router is not tagged " + decommissionTag + "=approved")
		return
	}

	// success is not sent: deleting the router closes the router connection
	if err := self.network.Router.Delete(self.router.Id, self.newChangeContext(ch, "decommission.router")); err != nil {
		refuse(err.Error())
		return
	}
	log.Info("router decommissioned")
}
