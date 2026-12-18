package health

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/smartcontractkit/chainlink-ccv/common/static"
	"github.com/smartcontractkit/chainlink-common/pkg/beholder"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
)

// mockDegradedComponent is ready but missing something, which /health reports as degraded.
type mockDegradedComponent struct {
	name string
}

func (m *mockDegradedComponent) Ready() error { return nil }

func (m *mockDegradedComponent) Degraded() error { return errors.New("one chain skipped") }

func (m *mockDegradedComponent) HealthReport() map[string]error { return map[string]error{} }

func (m *mockDegradedComponent) Name() string { return m.name }

// recorded is one collection of the instruments the recorder writes.
type recorded struct {
	statuses     map[string]int64
	healthLayers map[string]string
	uptime       map[string]float64
	version      int64
}

// installCollectingMeter points the Beholder meter at a manual reader and returns the reader.
func installCollectingMeter(t *testing.T) *sdkmetric.ManualReader {
	t.Helper()

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	prev := beholder.GetClient()
	client := *beholder.NewNoopClient()
	client.Meter = provider.Meter("healthtest")
	beholder.SetClient(&client)
	t.Cleanup(func() { beholder.SetClient(prev) })

	return reader
}

func startRecorder(t *testing.T, manager *Manager, attrs ...attribute.KeyValue) *MetricsRecorder {
	t.Helper()
	recorder, err := NewMetricsRecorder(logger.Test(t), manager, attrs...)
	require.NoError(t, err)
	require.NoError(t, recorder.Start(t.Context()))
	t.Cleanup(func() { require.NoError(t, recorder.Close()) })
	return recorder
}

func collect(t *testing.T, reader *sdkmetric.ManualReader) recorded {
	t.Helper()

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))

	out := recorded{
		statuses:     make(map[string]int64),
		healthLayers: make(map[string]string),
		uptime:       make(map[string]float64),
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case healthInstrument:
				gauge, ok := m.Data.(metricdata.Gauge[int64])
				require.True(t, ok, "health must be an Int64Gauge")
				for _, dp := range gauge.DataPoints {
					id, _ := dp.Attributes.Value(serviceIDAttribute)
					out.statuses[id.AsString()] = dp.Value
					layer, _ := dp.Attributes.Value("layer")
					out.healthLayers[id.AsString()] = layer.AsString()
				}
			case uptimeInstrument:
				sum, ok := m.Data.(metricdata.Sum[float64])
				require.True(t, ok, "uptime_seconds must be a Float64Counter")
				for _, dp := range sum.DataPoints {
					version, ok := dp.Attributes.Value(versionAttribute)
					require.True(t, ok, "uptime_seconds must carry the version label")
					require.Equal(t, static.Version, version.AsString())
					commit, ok := dp.Attributes.Value(commitAttribute)
					require.True(t, ok, "uptime_seconds must carry the commit label")
					require.Equal(t, static.Sha, commit.AsString())
					layer, _ := dp.Attributes.Value("layer")
					out.uptime[layer.AsString()] = dp.Value
				}
			case versionInstrument:
				sum, ok := m.Data.(metricdata.Sum[int64])
				require.True(t, ok, "version must be an Int64Counter")
				require.Len(t, sum.DataPoints, 1)
				dp := sum.DataPoints[0]
				require.Equal(t, 2, dp.Attributes.Len(), "version carries only version and commit")
				out.version = dp.Value
			}
		}
	}
	return out
}

// resetVersionOnce makes the per-process version counter fresh for a test.
func resetVersionOnce() {
	versionOnce = sync.Once{}
}

func TestMetricsRecorder_HealthByComponent(t *testing.T) {
	resetVersionOnce()
	reader := installCollectingMeter(t)

	manager := NewManager(logger.Test(t))
	manager.Register(&mockHealthyComponent{name: "ready"})
	manager.Register(&mockDegradedComponent{name: "degraded"})
	manager.Register(&mockUnhealthyComponent{name: "not_ready"})

	startRecorder(t, manager)
	got := collect(t, reader)

	require.Equal(t, map[string]int64{"ready": 1, "degraded": 1, "not_ready": 0}, got.statuses)
	require.Equal(t, map[string]string{"ready": "app", "degraded": "app", "not_ready": "app"}, got.healthLayers)
	require.Equal(t, map[string]float64{"app": metricsInterval.Seconds()}, got.uptime)
	require.EqualValues(t, 1, got.version, "version is recorded once at start")
}

func TestMetricsRecorder_EmptyManager(t *testing.T) {
	resetVersionOnce()
	reader := installCollectingMeter(t)

	startRecorder(t, NewManager(logger.Test(t)))
	got := collect(t, reader)

	require.Empty(t, got.statuses)
	require.Equal(t, map[string]float64{"app": metricsInterval.Seconds()}, got.uptime)
}

func TestMetricsRecorder_VersionRecordedOncePerProcess(t *testing.T) {
	resetVersionOnce()
	reader := installCollectingMeter(t)

	require.NoError(t, RecordVersion(t.Context()))
	beforeBootstrap := collect(t, reader)
	require.EqualValues(t, 1, beforeBootstrap.version)
	require.Empty(t, beforeBootstrap.uptime)
	require.Empty(t, beforeBootstrap.statuses)

	bootstrap := NewManager(logger.Test(t))
	bootstrap.Register(&mockHealthyComponent{name: "bootstrap"})
	startRecorder(t, bootstrap, attribute.String("layer", "bootstrap"))
	beforeJob := collect(t, reader)
	require.EqualValues(t, 1, beforeJob.version)
	require.Equal(t, map[string]int64{"bootstrap": 1}, beforeJob.statuses)
	require.Equal(t, map[string]string{"bootstrap": "bootstrap"}, beforeJob.healthLayers)
	require.Equal(t, map[string]float64{"bootstrap": metricsInterval.Seconds()}, beforeJob.uptime)

	manager := NewManager(logger.Test(t))
	manager.Register(&mockHealthyComponent{name: "ready"})

	// Replacing a job rebuilds its recorder while leaving the bootstrap recorder running.
	first := startRecorder(t, manager)
	early := collect(t, reader)
	require.NoError(t, first.Close())

	startRecorder(t, manager)
	late := collect(t, reader)

	require.EqualValues(t, 1, early.version)
	require.EqualValues(t, 1, late.version, "version counts once per process, not once per recorder")
	require.Equal(t, map[string]string{"bootstrap": "bootstrap", "ready": "app"}, late.healthLayers)
	require.Equal(t, map[string]float64{
		"bootstrap": metricsInterval.Seconds(),
		"app":       2 * metricsInterval.Seconds(),
	}, late.uptime)
}

func TestHealthStatusValue(t *testing.T) {
	require.EqualValues(t, 1, healthStatusValue(Ready))
	require.EqualValues(t, 1, healthStatusValue(Degraded))
	require.EqualValues(t, 0, healthStatusValue(NotReady))
}

func TestMetricsRecorder_CloseBeforeStart(t *testing.T) {
	resetVersionOnce()

	recorder, err := NewMetricsRecorder(logger.Test(t), NewManager(logger.Test(t)))
	require.NoError(t, err)

	require.NoError(t, recorder.Close(), "closing an unstarted recorder must not fail")
	require.NoError(t, recorder.Close(), "closing twice must not fail")
}
