// Copyright 2026 Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	channelmetrics "github.com/hanzozt/channel/v4/metrics"
	channelmetricspb "github.com/hanzozt/channel/v4/metrics/metrics_pb"
	ztmetrics "github.com/hanzozt/metrics"
	"google.golang.org/protobuf/proto"
)

// ChannelRegistry adapts a zt metrics.Registry to channel/v4/metrics.Registry
// so xgress metrics registered by sdk-golang land in the router's native registry.
func ChannelRegistry(reg ztmetrics.Registry) channelmetrics.Registry {
	if reg == nil {
		return nil
	}
	return &channelRegistryAdapter{reg: reg}
}

type channelRegistryAdapter struct {
	reg ztmetrics.Registry
}

func (a *channelRegistryAdapter) SourceId() string {
	return a.reg.SourceId()
}

func (a *channelRegistryAdapter) Gauge(name string) channelmetrics.Gauge {
	return a.reg.Gauge(name)
}

func (a *channelRegistryAdapter) FuncGauge(name string, f func() int64) channelmetrics.Gauge {
	return a.reg.FuncGauge(name, f)
}

func (a *channelRegistryAdapter) Meter(name string) channelmetrics.Meter {
	return a.reg.Meter(name)
}

func (a *channelRegistryAdapter) Histogram(name string) channelmetrics.Histogram {
	return wrapHistogram(a.reg.Histogram(name))
}

func (a *channelRegistryAdapter) Timer(name string) channelmetrics.Timer {
	return wrapTimer(a.reg.Timer(name))
}

func (a *channelRegistryAdapter) EachMetric(visitor func(name string, metric channelmetrics.Metric)) {
	a.reg.EachMetric(func(name string, metric ztmetrics.Metric) {
		visitor(name, adaptMetric(metric))
	})
}

func (a *channelRegistryAdapter) GetGauge(name string) channelmetrics.Gauge {
	return a.reg.GetGauge(name)
}

func (a *channelRegistryAdapter) GetMeter(name string) channelmetrics.Meter {
	return a.reg.GetMeter(name)
}

func (a *channelRegistryAdapter) GetHistogram(name string) channelmetrics.Histogram {
	return wrapHistogram(a.reg.GetHistogram(name))
}

func (a *channelRegistryAdapter) GetTimer(name string) channelmetrics.Timer {
	return wrapTimer(a.reg.GetTimer(name))
}

func (a *channelRegistryAdapter) IsValidMetric(name string) bool {
	return a.reg.IsValidMetric(name)
}

func (a *channelRegistryAdapter) Poll() *channelmetricspb.MetricsMessage {
	src := a.reg.Poll()
	if src == nil {
		return nil
	}
	b, err := proto.Marshal(src)
	if err != nil {
		return &channelmetricspb.MetricsMessage{SourceId: src.SourceId, Tags: src.Tags}
	}
	out := &channelmetricspb.MetricsMessage{}
	if err := out.UnmarshalBinary(b); err != nil {
		return &channelmetricspb.MetricsMessage{SourceId: src.SourceId, Tags: src.Tags}
	}
	return out
}

func (a *channelRegistryAdapter) AcceptVisitor(visitor channelmetrics.Visitor) {
	a.reg.AcceptVisitor(&channelVisitorAdapter{visitor: visitor})
}

func (a *channelRegistryAdapter) DisposeAll() {
	a.reg.DisposeAll()
}

func adaptMetric(m ztmetrics.Metric) channelmetrics.Metric {
	switch v := m.(type) {
	case ztmetrics.Histogram:
		return wrapHistogram(v)
	case ztmetrics.Timer:
		return wrapTimer(v)
	default:
		return m
	}
}

type channelVisitorAdapter struct {
	visitor channelmetrics.Visitor
}

func (v *channelVisitorAdapter) VisitGauge(name string, gauge ztmetrics.Gauge) {
	v.visitor.VisitGauge(name, gauge)
}

func (v *channelVisitorAdapter) VisitMeter(name string, meter ztmetrics.Meter) {
	v.visitor.VisitMeter(name, meter)
}

func (v *channelVisitorAdapter) VisitHistogram(name string, histogram ztmetrics.Histogram) {
	v.visitor.VisitHistogram(name, wrapHistogram(histogram))
}

func (v *channelVisitorAdapter) VisitTimer(name string, timer ztmetrics.Timer) {
	v.visitor.VisitTimer(name, wrapTimer(timer))
}

func wrapHistogram(h ztmetrics.Histogram) channelmetrics.Histogram {
	if h == nil {
		return nil
	}
	return histogramAdapter{h}
}

type histogramAdapter struct {
	ztmetrics.Histogram
}

func (h histogramAdapter) CreateSnapshot() channelmetrics.Histogram {
	return wrapHistogram(h.Histogram.CreateSnapshot())
}

func wrapTimer(t ztmetrics.Timer) channelmetrics.Timer {
	if t == nil {
		return nil
	}
	return timerAdapter{t}
}

type timerAdapter struct {
	ztmetrics.Timer
}

func (t timerAdapter) CreateSnapshot() channelmetrics.Timer {
	return wrapTimer(t.Timer.CreateSnapshot())
}
