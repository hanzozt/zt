// Copyright 2026 Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package protobufs

import (
	"errors"
	"testing"

	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/sdk-golang/pb/edge_client_pb"
	"github.com/hanzozt/zt/v2/common/pb/ctrl_pb"
	"github.com/hanzozt/zt/v2/common/pb/mgmt_pb"
	"github.com/stretchr/testify/require"
)

type typedPostureResponses struct {
	*edge_client_pb.PostureResponses
}

func (*typedPostureResponses) GetContentType() int32 {
	return int32(edge_client_pb.ContentType_PostureResponseType)
}

func TestProtoMessagesRoundTrip(t *testing.T) {
	req := &ctrl_pb.InspectRequest{RequestedValues: []string{"capability", "config"}}
	msg := MarshalTyped(req).ToSendable().Msg()
	require.Equal(t, req.GetContentType(), msg.ContentType)

	decodedReq := &ctrl_pb.InspectRequest{}
	require.NoError(t, TypedResponse(decodedReq).Unmarshall(msg, nil))
	require.Equal(t, req.RequestedValues, decodedReq.RequestedValues)

	mgmtReq := &mgmt_pb.StreamTracesRequest{
		EnabledFilter: true,
		FilterType:    mgmt_pb.TraceFilterType_INCLUDE,
		ContentTypes:  []int32{int32(ctrl_pb.ContentType_RouteType)},
	}
	mgmtMsg := MarshalProto(int32(mgmt_pb.ContentType_StreamTracesRequestType), mgmtReq).ToSendable().Msg()
	decodedMgmt := &mgmt_pb.StreamTracesRequest{}
	require.NoError(t, Unmarshal(mgmtMsg.Body, decodedMgmt))
	require.Equal(t, mgmtReq.EnabledFilter, decodedMgmt.EnabledFilter)
	require.Equal(t, mgmtReq.FilterType, decodedMgmt.FilterType)
	require.Equal(t, mgmtReq.ContentTypes, decodedMgmt.ContentTypes)
}

func TestCodecMessagesRoundTrip(t *testing.T) {
	src := &edge_client_pb.PostureResponses{
		Responses: []*edge_client_pb.PostureResponse{
			{
				Type: &edge_client_pb.PostureResponse_Domain_{
					Domain: &edge_client_pb.PostureResponse_Domain{Name: "hanzo.internal"},
				},
			},
			{
				Type: &edge_client_pb.PostureResponse_Macs_{
					Macs: &edge_client_pb.PostureResponse_Macs{Addresses: []string{"00:11:22:33:44:55"}},
				},
			},
		},
	}

	env := MarshalProto(int32(edge_client_pb.ContentType_PostureResponseType), src)
	wireMsg := env.ToSendable().Msg()
	require.Equal(t, int32(edge_client_pb.ContentType_PostureResponseType), wireMsg.ContentType)

	var decoded edge_client_pb.PostureResponses
	require.NoError(t, Unmarshal(wireMsg.Body, &decoded))
	require.Len(t, decoded.Responses, 2)
	require.Equal(t, "hanzo.internal", decoded.Responses[0].GetDomain().GetName())
	require.Equal(t, []string{"00:11:22:33:44:55"}, decoded.Responses[1].GetMacs().GetAddresses())

	typedSrc := &typedPostureResponses{PostureResponses: src}
	typedMsg := MarshalTyped(typedSrc).ToSendable().Msg()
	typedDst := &typedPostureResponses{PostureResponses: &edge_client_pb.PostureResponses{}}
	require.NoError(t, TypedResponse(typedDst).Unmarshall(typedMsg, nil))
	require.Len(t, typedDst.Responses, 2)
	require.Equal(t, "hanzo.internal", typedDst.Responses[0].GetDomain().GetName())
}

func TestValidationAndErrors(t *testing.T) {
	req := &ctrl_pb.InspectRequest{RequestedValues: []string{"x"}}
	msg := MarshalTyped(req).ToSendable().Msg()

	wrongTarget := &ctrl_pb.InspectResponse{}
	err := TypedResponse(wrongTarget).Unmarshall(msg, nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unexpected response type")

	closedErr := errors.New("closed")
	require.EqualError(t, TypedResponse(wrongTarget).Unmarshall(msg, closedErr), closedErr.Error())
	require.Error(t, TypedResponse((*ctrl_pb.InspectResponse)(nil)).Unmarshall(msg, nil))
	require.Error(t, TypedResponse("not-a-message").Unmarshall(msg, nil))
	require.Error(t, TypedResponse(wrongTarget).Unmarshall(nil, nil))

	var typedNil *ctrl_pb.InspectRequest
	errMsg := MarshalTyped(typedNil)
	_, ok := errMsg.(channel.Envelope)
	require.True(t, ok)
	_, marshalErr := Marshal(typedNil)
	require.Error(t, marshalErr)
	_, unsupportedErr := Marshal(struct{}{})
	require.Error(t, unsupportedErr)
	require.Error(t, Unmarshal([]byte{1}, struct{}{}))
}
