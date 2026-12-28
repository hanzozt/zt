// Copyright 2026 Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Package protobufs bridges channel/v4 TLV codec messages and google.golang.org/protobuf
// messages over wire-compatible proto3 framing.
package protobufs

import (
	"reflect"

	"github.com/hanzozt/channel/v4"
	"github.com/hanzozt/channel/v4/codec"
	"github.com/pkg/errors"
	"google.golang.org/protobuf/proto"
)

// TypedMessage is implemented by both proto.Message and codec.Message types
// that expose a channel ContentType.
type TypedMessage interface {
	GetContentType() int32
}

func isNilMessage(msg any) bool {
	if msg == nil {
		return true
	}
	v := reflect.ValueOf(msg)
	return v.Kind() == reflect.Ptr && v.IsNil()
}

// Marshal encodes a codec.Message or proto.Message into proto3 wire bytes.
func Marshal(msg any) ([]byte, error) {
	if isNilMessage(msg) {
		return nil, errors.Errorf("cannot marshal nil %v", reflect.TypeOf(msg))
	}
	switch m := msg.(type) {
	case codec.Message:
		return codec.Marshal(m)
	case proto.Message:
		return proto.Marshal(m)
	default:
		return nil, errors.Errorf("unsupported message type %T: expected codec.Message or proto.Message", msg)
	}
}

// Unmarshal decodes proto3 wire bytes into a codec.Message or proto.Message.
func Unmarshal(b []byte, msg any) error {
	if isNilMessage(msg) {
		return errors.Errorf("cannot unmarshal into nil %v", reflect.TypeOf(msg))
	}
	switch m := msg.(type) {
	case codec.Message:
		return codec.Unmarshal(b, m)
	case proto.Message:
		return proto.Unmarshal(b, m)
	default:
		return errors.Errorf("unsupported message type %T: expected codec.Message or proto.Message", msg)
	}
}

// MarshalProto encodes msg (either codec.Message or proto.Message) into a channel.Envelope.
func MarshalProto(contentType int32, msg any) channel.Envelope {
	b, err := Marshal(msg)
	if err != nil {
		return channel.NewErrorEnvelope(errors.Wrapf(err, "failed to marshal %v", reflect.TypeOf(msg)))
	}
	return channel.NewMessage(contentType, b)
}

// MarshalTyped encodes a TypedMessage (codec.Message or proto.Message) using its GetContentType().
func MarshalTyped(msg any) channel.Envelope {
	if isNilMessage(msg) {
		return channel.NewErrorEnvelope(errors.Errorf("failed to marshal nil %v", reflect.TypeOf(msg)))
	}
	tm, ok := msg.(TypedMessage)
	if !ok {
		return channel.NewErrorEnvelope(errors.Errorf("message %T does not implement TypedMessage", msg))
	}
	return MarshalProto(tm.GetContentType(), msg)
}

// TypedResponse wraps a target TypedMessage for decoding reply messages.
func TypedResponse(message any) TypedResponseImpl {
	return TypedResponseImpl{message: message}
}

// TypedResponseImpl decodes a channel.Message into its wrapped message target.
type TypedResponseImpl struct {
	message any
}

// Unmarshall verifies err and ContentType match before decoding responseMsg.Body.
func (self TypedResponseImpl) Unmarshall(responseMsg *channel.Message, err error) error {
	if err != nil {
		return err
	}
	if isNilMessage(self.message) {
		return errors.Errorf("cannot unmarshal response into nil %v", reflect.TypeOf(self.message))
	}
	tm, ok := self.message.(TypedMessage)
	if !ok {
		return errors.Errorf("target %T does not implement TypedMessage", self.message)
	}
	if responseMsg == nil {
		return errors.New("unexpected nil response message")
	}
	if responseMsg.ContentType != tm.GetContentType() {
		return errors.Errorf("unexpected response type %v. expected %v",
			responseMsg.ContentType, tm.GetContentType())
	}
	return Unmarshal(responseMsg.Body, self.message)
}
