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
	"github.com/hanzozt/storage/boltz"
	"github.com/hanzozt/zt/v2/common/handler_common"
	"github.com/hanzozt/zt/v2/common/pb/ctrl_pb"
	"github.com/hanzozt/zt/v2/controller/command"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/hanzozt/zt/v2/controller/network"
	"github.com/michaelquigley/pfxlog"
	"google.golang.org/protobuf/proto"
)

type removeTerminatorsHandler struct {
	baseHandler
}

func newRemoveTerminatorsHandler(network *network.Network, router *model.Router) *removeTerminatorsHandler {
	return &removeTerminatorsHandler{
		baseHandler: baseHandler{
			router:  router,
			network: network,
		},
	}
}

func (self *removeTerminatorsHandler) ContentType() int32 {
	return int32(ctrl_pb.ContentType_RemoveTerminatorsRequestType)
}

func (self *removeTerminatorsHandler) HandleReceive(msg *channel.Message, ch channel.Channel) {
	log := pfxlog.ContextLogger(ch.Label())

	request := &ctrl_pb.RemoveTerminatorsRequest{}
	if err := proto.Unmarshal(msg.Body, request); err != nil {
		log.WithError(err).Error("failed to unmarshal remove terminator message")
		return
	}

	go self.handleRemoveTerminators(msg, ch, request)
}

func (self *removeTerminatorsHandler) handleRemoveTerminators(msg *channel.Message, ch channel.Channel, request *ctrl_pb.RemoveTerminatorsRequest) {
	log := pfxlog.ContextLogger(ch.Label())

	// only ids this controller can attribute to the router are deleted; one foreign id
	// refuses the whole batch
	var terminatorIds []string
	for _, id := range request.TerminatorIds {
		terminator, err := self.network.Terminator.Read(id)
		if boltz.IsErrNotFoundErr(err) {
			log.
				WithField("routerId", ch.Id()).
				WithField("terminatorId", id).
				Info("delete requested of terminator that doesn't exist")
			continue
		}
		if err != nil {
			handler_common.SendFailure(msg, ch, err.Error())
			return
		}
		if !self.ownsTerminator(terminator, "fabric.remove.terminators.batch") {
			handler_common.SendFailure(msg, ch, "terminator belongs to another router")
			return
		}
		terminatorIds = append(terminatorIds, id)
	}

	if len(terminatorIds) == 0 {
		log.
			WithField("routerId", ch.Id()).
			WithField("terminatorIds", request.TerminatorIds).
			Info("responding to batch terminator delete for non-present terminators")
		handler_common.SendSuccess(msg, ch, "")
		return
	}

	if err := self.network.Terminator.DeleteBatch(terminatorIds, self.newChangeContext(ch, "fabric.remove.terminators.batch")); err == nil {
		log.
			WithField("routerId", ch.Id()).
			WithField("terminatorIds", request.TerminatorIds).
			Info("removed terminators")
		handler_common.SendSuccess(msg, ch, "")
	} else if command.WasRateLimited(err) {
		handler_common.SendServerBusy(msg, ch, "remove.terminators")
	} else {
		handler_common.SendFailure(msg, ch, err.Error())
	}
}
