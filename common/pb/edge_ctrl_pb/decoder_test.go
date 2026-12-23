package edge_ctrl_pb

import (
	"testing"

	"github.com/hanzozt/channel/v4"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDecoderOmitsTokens(t *testing.T) {
	const token = "secret-session-token"
	for contentType, body := range map[ContentType]proto.Message{
		ContentType_SessionRemovedType:       &SessionRemoved{Tokens: []string{token}},
		ContentType_CreateCircuitRequestType: &CreateCircuitRequest{SessionToken: token},
	} {
		b, err := proto.Marshal(body)
		require.NoError(t, err)
		decoded, ok := Decoder{}.Decode(channel.NewMessage(int32(contentType), b))
		require.True(t, ok)
		require.NotContains(t, string(decoded), token)
	}
}
