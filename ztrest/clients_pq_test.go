// Copyright 2026 Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package ztrest

import (
	"crypto/tls"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientsNewTlsClientConfigStrictPQDefault(t *testing.T) {
	c := &Clients{}
	cfg := c.NewTlsClientConfig()
	require.NotNil(t, cfg)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MaxVersion)
	assert.True(t, cfg.SessionTicketsDisabled)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, cfg.CurvePreferences)
}
