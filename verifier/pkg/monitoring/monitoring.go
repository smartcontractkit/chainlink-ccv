package monitoring

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	commonmetrics "github.com/smartcontractkit/chainlink-ccv/common/metrics"
	"github.com/smartcontractkit/chainlink-ccv/common/monitoring/tracing"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	verifier "github.com/smartcontractkit/chainlink-ccv/verifier/pkg/vtypes"
	"github.com/smartcontractkit/chainlink-common/pkg/beholder"
	"github.com/smartcontractkit/chainlink-common/pkg/metrics"
)

var _ verifier.Monitoring = (*VerifierBeholderMonitoring)(nil)

// VerifierBeholderMonitoring provides beholder-based monitoring for the verifier.
type VerifierBeholderMonitoring struct {
	metrics verifier.MetricLabeler
	tracing tracing.Tracing
	commonmetrics.ServiceMetrics
}

// InitMonitoring initializes the beholder monitoring system for the verifier.
func InitMonitoring(verifierServiceName string) (verifier.Monitoring, error) {
	// Initialize the verifier metrics
	verifierMetrics, err := InitMetrics()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize verifier metrics: %w", err)
	}

	serviceMetrics, err := commonmetrics.NewServiceMetrics(metrics.NewLabeler(), verifierServiceName)
	if err != nil {
		return nil, fmt.Errorf("failed to create service metrics: %w", err)
	}

	return &VerifierBeholderMonitoring{
		metrics:        NewVerifierMetricLabeler(metrics.NewLabeler(), verifierMetrics),
		tracing:        tracing.NewTracing(beholder.GetTracer()),
		ServiceMetrics: serviceMetrics,
	}, nil
}

func (v *VerifierBeholderMonitoring) Metrics() verifier.MetricLabeler {
	return v.metrics
}

func (v *VerifierBeholderMonitoring) Tracing() tracing.Tracing {
	return v.tracing
}

var (
	_ verifier.Monitoring    = (*FakeVerifierMonitoring)(nil)
	_ verifier.MetricLabeler = (*FakeVerifierMetricLabeler)(nil)
)

// noopServiceMetrics implements commonmetrics.ServiceMetrics with no-op behavior for tests/fakes.
type noopServiceMetrics struct{}

func (noopServiceMetrics) RecordServiceStarted(context.Context)                             {}
func (noopServiceMetrics) RecordChainHealthy(context.Context, protocol.ChainSelector, bool) {}

type FakeVerifierMonitoring struct {
	Fake    *FakeVerifierMetricLabeler
	tracing tracing.Tracing
	commonmetrics.ServiceMetrics
}

func (f FakeVerifierMonitoring) Metrics() verifier.MetricLabeler {
	return f.Fake
}

func (f FakeVerifierMonitoring) Tracing() tracing.Tracing {
	return f.tracing
}

func NewFakeVerifierMonitoring() *FakeVerifierMonitoring {
	return &FakeVerifierMonitoring{
		Fake:           &FakeVerifierMetricLabeler{},
		tracing:        tracing.NewTracing(beholder.GetTracer()),
		ServiceMetrics: noopServiceMetrics{},
	}
}

type FakeVerifierMetricLabeler struct {
	mu     sync.RWMutex
	labels []string

	SourceChainLatestBLock            atomic.Int64
	SourceChainFinalizedBlock         atomic.Int64
	SourceChainSafeBlock              atomic.Int64
	CriticalSourceInvariantViolations atomic.Int64

	E2ELatencyCalls []E2ELatencyCall

	// ChainBlocks and ReaderBlocks hold the last value recorded per head and per position.
	ChainBlocks  map[string]uint64
	ReaderBlocks map[string]uint64
}

// ChainBlock returns the last value recorded for a head and whether one was recorded.
func (f *FakeVerifierMetricLabeler) ChainBlock(head string) (uint64, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	v, ok := f.ChainBlocks[head]
	return v, ok
}

// ReaderBlock returns the last value recorded for a position and whether one was recorded.
func (f *FakeVerifierMetricLabeler) ReaderBlock(position string) (uint64, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	v, ok := f.ReaderBlocks[position]
	return v, ok
}

func (f *FakeVerifierMetricLabeler) RecordSourceChainBlock(_ context.Context, head string, blockNum uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ChainBlocks == nil {
		f.ChainBlocks = make(map[string]uint64)
	}
	f.ChainBlocks[head] = blockNum
}

func (f *FakeVerifierMetricLabeler) RecordSourceReaderBlock(_ context.Context, position string, blockNum uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ReaderBlocks == nil {
		f.ReaderBlocks = make(map[string]uint64)
	}
	f.ReaderBlocks[position] = blockNum
}

type E2ELatencyCall struct {
	Labels  []string
	Latency time.Duration
}

func (f *FakeVerifierMetricLabeler) Labels() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()

	return f.labels
}

func (f *FakeVerifierMetricLabeler) With(keyValues ...string) verifier.MetricLabeler {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.labels = keyValues
	return f
}

func (f *FakeVerifierMetricLabeler) RecordMessageE2ELatency(_ context.Context, latency time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.E2ELatencyCalls = append(f.E2ELatencyCalls, E2ELatencyCall{
		Labels:  append([]string(nil), f.labels...),
		Latency: latency,
	})
}

func (f *FakeVerifierMetricLabeler) IncrementMessagesProcessed(context.Context) {}

func (f *FakeVerifierMetricLabeler) IncrementMessagesVerificationFailed(context.Context) {}
func (f *FakeVerifierMetricLabeler) IncrementMessageTransition(context.Context, string, string, string) {
}
func (f *FakeVerifierMetricLabeler) IncrementMessageFailure(context.Context, string, bool, string) {}
func (f *FakeVerifierMetricLabeler) RecordMessagesInFlight(context.Context, string, int64)         {}
func (f *FakeVerifierMetricLabeler) RecordOldestMessageAge(context.Context, string, time.Duration) {}

func (f *FakeVerifierMetricLabeler) IncrementHeartbeatsSent(context.Context) {}

func (f *FakeVerifierMetricLabeler) IncrementHeartbeatsFailed(context.Context) {}

func (f *FakeVerifierMetricLabeler) RecordHeartbeatDuration(context.Context, time.Duration) {}

func (f *FakeVerifierMetricLabeler) SetVerifierHeartbeatTimestamp(context.Context, int64) {}

func (f *FakeVerifierMetricLabeler) SetVerifierHeartbeatSentChainHeads(context.Context, uint64) {}

func (f *FakeVerifierMetricLabeler) SetVerifierHeartbeatChainHeads(context.Context, uint64) {}

func (f *FakeVerifierMetricLabeler) SetVerifierHeartbeatScore(context.Context, float64) {}

func (f *FakeVerifierMetricLabeler) RecordMessageVerificationDuration(context.Context, time.Duration) {
}

func (f *FakeVerifierMetricLabeler) RecordStorageWriteDuration(context.Context, time.Duration) {}

func (f *FakeVerifierMetricLabeler) RecordVerificationQueueLatency(context.Context, time.Duration) {}

func (f *FakeVerifierMetricLabeler) RecordTaskVerificationQueueSize(context.Context, int64) {}

func (f *FakeVerifierMetricLabeler) RecordStorageWriteQueueSize(context.Context, int64) {}

func (f *FakeVerifierMetricLabeler) IncrementStorageWriteErrors(context.Context) {}

func (f *FakeVerifierMetricLabeler) IncrementTaskVerificationPermanentErrors(context.Context) {}

func (f *FakeVerifierMetricLabeler) IncrementCriticalSourceInvariantViolations(context.Context) {
	f.CriticalSourceInvariantViolations.Add(1)
}

func (f *FakeVerifierMetricLabeler) RecordSourceChainLatestBlock(_ context.Context, blockNum int64) {
	f.SourceChainLatestBLock.Store(blockNum)
}

func (f *FakeVerifierMetricLabeler) RecordSourceChainFinalizedBlock(_ context.Context, blockNum int64) {
	f.SourceChainFinalizedBlock.Store(blockNum)
}

func (f *FakeVerifierMetricLabeler) RecordSourceChainSafeBlock(_ context.Context, blockNum int64) {
	f.SourceChainSafeBlock.Store(blockNum)
}

func (f *FakeVerifierMetricLabeler) RecordReorgTrackedSeqNums(ctx context.Context, count int64) {}
func (f *FakeVerifierMetricLabeler) SetSourceReaderState(context.Context, string)               {}
func (f *FakeVerifierMetricLabeler) SetSourceReaderLastSuccessfulPollTimestamp(context.Context, int64) {
}

func (f *FakeVerifierMetricLabeler) SetSourceReaderLastProcessedFinalizedBlock(context.Context, int64) {
}

func (f *FakeVerifierMetricLabeler) SetVerifierFinalityViolated(ctx context.Context, selector protocol.ChainSelector, violated bool) {
}

func (f *FakeVerifierMetricLabeler) SetRemoteChainCursed(ctx context.Context, localSelector, remoteSelector protocol.ChainSelector, cursed bool) {
}

func (f *FakeVerifierMetricLabeler) SetLocalChainGlobalCursed(ctx context.Context, localSelector protocol.ChainSelector, globalCurse bool) {
}

func (f *FakeVerifierMetricLabeler) SetMessageDisablementRulesRefreshFailure(context.Context, int64) {
}

func (f *FakeVerifierMetricLabeler) RecordMessageDisablementRulesMismatch(context.Context) {}

func (f *FakeVerifierMetricLabeler) IncrementActiveRequestsCounter(context.Context) {}

func (f *FakeVerifierMetricLabeler) IncrementHTTPRequestCounter(context.Context) {}

func (f *FakeVerifierMetricLabeler) DecrementActiveRequestsCounter(context.Context) {}

func (f *FakeVerifierMetricLabeler) RecordHTTPRequestDuration(context.Context, time.Duration, string, string, int) {
}

func (f *FakeVerifierMetricLabeler) RecordStorageQueryDuration(context.Context, string, time.Duration) {
}

func (f *FakeVerifierMetricLabeler) RecordTokenAttestationDuration(context.Context, string, time.Duration) {
}

func (f *FakeVerifierMetricLabeler) IncrementTokenAttestationFetch(context.Context, string, string) {
}

func (f *FakeVerifierMetricLabeler) IncrementTokenHTTPActiveRequests(context.Context, string) {
}

func (f *FakeVerifierMetricLabeler) DecrementTokenHTTPActiveRequests(context.Context, string) {
}

func (f *FakeVerifierMetricLabeler) IncrementTokenHTTPRateLimited(context.Context, string, string) {
}

func (f *FakeVerifierMetricLabeler) RecordTokenHTTPRequest(context.Context, string, string, string, int, time.Duration) {
}

func (f *FakeVerifierMetricLabeler) RecordTokenHTTPCooldownSeconds(context.Context, string, time.Duration) {
}

func (f *FakeVerifierMetricLabeler) RecordPolicyHTTPRequestDuration(context.Context, string, time.Duration) {
}
