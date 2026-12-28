// Copyright 2026 Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"testing"
	"time"

	channelmetrics "github.com/hanzozt/channel/v4/metrics"
	ztmetrics "github.com/hanzozt/metrics"
	"github.com/stretchr/testify/require"
)

func TestChannelRegistryAdapter(t *testing.T) {
	require.Nil(t, ChannelRegistry(nil))

	reg := ztmetrics.NewRegistry("test-router", map[string]string{"env": "test"})
	adapted := ChannelRegistry(reg)

	require.Equal(t, "test-router", adapted.SourceId())

	m := adapted.Meter("xgress.tx.bytes")
	m.Mark(42)
	require.Equal(t, int64(42), reg.GetMeter("xgress.tx.bytes").Count())

	adapted.FuncGauge("xgress.retransmits.queue_size", func() int64 { return 7 })
	require.Equal(t, int64(7), reg.GetGauge("xgress.retransmits.queue_size").Value())

	timer := adapted.Timer("xgress.write.time")
	timer.Update(5 * time.Millisecond)
	require.NotNil(t, timer.CreateSnapshot())
	require.Equal(t, int64(1), reg.GetTimer("xgress.write.time").Count())

	snap := adapted.Poll()
	require.NotNil(t, snap)
	require.Equal(t, "test-router", snap.SourceId)

	var seen []string
	adapted.AcceptVisitor(channelVisitorFunc(func(name string) { seen = append(seen, name) }))
	require.Contains(t, seen, "xgress.tx.bytes")

	adapted.DisposeAll()
}

type channelVisitorFunc func(name string)

func (f channelVisitorFunc) VisitGauge(name string, _ channelmetrics.Gauge)         { f(name) }
func (f channelVisitorFunc) VisitMeter(name string, _ channelmetrics.Meter)         { f(name) }
func (f channelVisitorFunc) VisitHistogram(name string, _ channelmetrics.Histogram) { f(name) }
func (f channelVisitorFunc) VisitTimer(name string, _ channelmetrics.Timer)         { f(name) }
