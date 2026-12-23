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
	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/zt/v2/common/handler_common"
	"github.com/hanzozt/zt/v2/common/pb/ctrl_pb"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/network"
	"github.com/michaelquigley/pfxlog"
)

type createTerminatorHandler struct {
	baseHandler
}

func newCreateTerminatorHandler(network *network.Network, router *model.Router) *createTerminatorHandler {
	return &createTerminatorHandler{
		baseHandler: baseHandler{
			network: network,
			router:  router,
		},
	}
}

func (self *createTerminatorHandler) ContentType() int32 {
	return int32(ctrl_pb.ContentType_CreateTerminatorRequestType)
}

// HandleReceive refuses every request. Routers create terminators through the edge control
// handlers, which check the session and its bind permission; this message carries neither.
func (self *createTerminatorHandler) HandleReceive(msg *channel.Message, ch channel.Channel) {
	pfxlog.ContextLogger(ch.Label()).
		WithField("routerId", self.router.Id).
		WithField("audit", true).
		Error("refused fabric create terminator request")
	go handler_common.SendFailure(msg, ch, "fabric create terminator is not permitted")
}
