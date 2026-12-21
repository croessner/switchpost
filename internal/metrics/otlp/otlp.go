// Package otlp pushes a metrics registry to an OpenTelemetry collector
// over OTLP/HTTP with binary Protobuf (M4.5 WP-4d, telemetry contract
// "Configuration design"). The request is encoded by hand with protowire
// after opentelemetry-proto v1 (collector/metrics/v1
// ExportMetricsServiceRequest), so no generated OTLP code is needed.
//
// Counters are cumulative monotonic sums from the process start,
// gauges are gauges, and histograms are cumulative explicit-bucket
// histograms. Label names and values become data point attributes, so
// the bounded label rules of the registry apply to OTLP as well.
package otlp

import (
	"math"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/croessner/switchpost/internal/metrics"
)

// Field numbers of opentelemetry-proto v1.
const (
	reqResourceMetrics = 1 // ExportMetricsServiceRequest.resource_metrics

	rmResource     = 1 // ResourceMetrics.resource
	rmScopeMetrics = 2 // ResourceMetrics.scope_metrics

	resAttributes = 1 // Resource.attributes

	smScope   = 1 // ScopeMetrics.scope
	smMetrics = 2 // ScopeMetrics.metrics

	scopeName    = 1 // InstrumentationScope.name
	scopeVersion = 2 // InstrumentationScope.version

	kvKey   = 1 // KeyValue.key
	kvValue = 2 // KeyValue.value

	anyString = 1 // AnyValue.string_value

	metricName        = 1 // Metric.name
	metricDescription = 2 // Metric.description
	metricGauge       = 5 // Metric.gauge
	metricSum         = 7 // Metric.sum
	metricHistogram   = 9 // Metric.histogram

	dataPoints  = 1 // Gauge, Sum and Histogram .data_points
	temporality = 2 // Sum and Histogram .aggregation_temporality
	monotonic   = 3 // Sum.is_monotonic

	cumulative = 2 // AGGREGATION_TEMPORALITY_CUMULATIVE

	ndpStart      = 2 // NumberDataPoint.start_time_unix_nano
	ndpTime       = 3 // NumberDataPoint.time_unix_nano
	ndpAsDouble   = 4 // NumberDataPoint.as_double
	ndpAttributes = 7 // NumberDataPoint.attributes

	hdpStart      = 2 // HistogramDataPoint.start_time_unix_nano
	hdpTime       = 3 // HistogramDataPoint.time_unix_nano
	hdpCount      = 4 // HistogramDataPoint.count
	hdpSum        = 5 // HistogramDataPoint.sum
	hdpBuckets    = 6 // HistogramDataPoint.bucket_counts
	hdpBounds     = 7 // HistogramDataPoint.explicit_bounds
	hdpAttributes = 9 // HistogramDataPoint.attributes
)

// Attribute is one resource attribute.
type Attribute struct{ Key, Value string }

// Encode returns the ExportMetricsServiceRequest of families with the
// resource attributes res, the instrumentation scope name and version,
// start as the start of every cumulative series and now as the time of
// every point (both in Unix nanoseconds).
func Encode(families []metrics.Family, res []Attribute, scope, version string, start, now uint64) []byte {
	var resource []byte
	for _, a := range res {
		resource = message(resource, resAttributes, keyValue(a.Key, a.Value))
	}

	var sm []byte

	sm = message(sm, smScope, str(str(nil, scopeName, scope), scopeVersion, version))

	for _, f := range families {
		if len(f.Series) == 0 {
			continue
		}

		sm = message(sm, smMetrics, metric(f, start, now))
	}

	var rm []byte

	rm = message(rm, rmResource, resource)
	rm = message(rm, rmScopeMetrics, sm)

	return message(nil, reqResourceMetrics, rm)
}

func metric(f metrics.Family, start, now uint64) []byte {
	var b []byte

	b = str(b, metricName, f.Name)
	b = str(b, metricDescription, f.Help)

	var body []byte

	for _, s := range f.Series {
		attrs := attributes(f.Labels, s.Values)

		if f.Kind == metrics.KindHistogram {
			body = message(body, dataPoints, histogramPoint(f.Buckets, s, attrs, start, now))

			continue
		}

		var p []byte
		if f.Kind == metrics.KindCounter {
			p = fixed64(p, ndpStart, start)
		}

		p = fixed64(p, ndpTime, now)
		p = fixed64(p, ndpAsDouble, math.Float64bits(s.Value))
		p = append(p, attrs(ndpAttributes)...)
		body = message(body, dataPoints, p)
	}

	switch f.Kind {
	case metrics.KindCounter:
		body = varint(body, temporality, cumulative)
		body = varint(body, monotonic, 1)

		return message(b, metricSum, body)
	case metrics.KindHistogram:
		body = varint(body, temporality, cumulative)

		return message(b, metricHistogram, body)
	default:
		return message(b, metricGauge, body)
	}
}

// histogramPoint converts the registry's cumulative bucket counts into
// OTLP's per-bucket counts, the last one for the overflow above the
// highest bound.
func histogramPoint(bounds []float64, s metrics.Series, attrs func(protowire.Number) []byte, start, now uint64) []byte {
	var p []byte

	p = fixed64(p, hdpStart, start)
	p = fixed64(p, hdpTime, now)
	p = fixed64(p, hdpCount, uint64(s.Value))
	p = fixed64(p, hdpSum, math.Float64bits(s.Sum))

	var counts []byte

	prev := 0.0
	for _, c := range s.Cumulative {
		counts = protowire.AppendFixed64(counts, uint64(c-prev))
		prev = c
	}

	counts = protowire.AppendFixed64(counts, uint64(s.Value-prev))
	p = protowire.AppendTag(p, hdpBuckets, protowire.BytesType)
	p = protowire.AppendBytes(p, counts)

	var bs []byte
	for _, v := range bounds {
		bs = protowire.AppendFixed64(bs, math.Float64bits(v))
	}

	if len(bs) > 0 {
		p = protowire.AppendTag(p, hdpBounds, protowire.BytesType)
		p = protowire.AppendBytes(p, bs)
	}

	return append(p, attrs(hdpAttributes)...)
}

// attributes returns the encoder of a series' attributes under a field
// number, which differs between point types.
func attributes(names, values []string) func(protowire.Number) []byte {
	return func(field protowire.Number) []byte {
		var b []byte
		for i, n := range names {
			b = message(b, field, keyValue(n, values[i]))
		}

		return b
	}
}

func keyValue(k, v string) []byte {
	return message(str(nil, kvKey, k), kvValue, str(nil, anyString, v))
}

func message(b []byte, field protowire.Number, m []byte) []byte {
	b = protowire.AppendTag(b, field, protowire.BytesType)

	return protowire.AppendBytes(b, m)
}

func str(b []byte, field protowire.Number, s string) []byte {
	if s == "" {
		return b
	}

	b = protowire.AppendTag(b, field, protowire.BytesType)

	return protowire.AppendString(b, s)
}

func fixed64(b []byte, field protowire.Number, v uint64) []byte {
	b = protowire.AppendTag(b, field, protowire.Fixed64Type)

	return protowire.AppendFixed64(b, v)
}

func varint(b []byte, field protowire.Number, v uint64) []byte {
	b = protowire.AppendTag(b, field, protowire.VarintType)

	return protowire.AppendVarint(b, v)
}
