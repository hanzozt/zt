package redact

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToken(t *testing.T) {
	// sha256("secret") begins 2bb80d537b1d
	require.Equal(t, "sha256:2bb80d537b1d", Token("secret"))
}
