package monitoring

import (
	"context"
	"fmt"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/smartcontractkit/chainlink-ccv/protocol"
	"github.com/smartcontractkit/chainlink-common/pkg/beholder"
	"github.com/smartcontractkit/chainlink-common/pkg/metrics"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

const (
	MessageTransitionStageDiscovery  = "discovery"
	MessageTransitionStageScheduling = "scheduling"
	MessageTransitionStageExecution  = "execution"
	MessageTransitionStageRetry      = "retry"

	MessageTransitionOutcomeDiscovered     = "discovered"
	MessageTransitionOutcomeScheduled      = "scheduled"
	MessageTransitionOutcomeAttempted      = "attempted"
	MessageTransitionOutcomeSucceeded      = "succeeded"
	MessageTransitionOutcomeSkipped        = "skipped"
	MessageTransitionOutcomeExpired        = "expired"
	MessageTransitionOutcomeRetryScheduled = "retry_scheduled"

	MessageTransitionReasonNone               = "none"
	MessageTransitionReasonDuplicate          = "duplicate"
	MessageTransitionReasonInvalidMessage     = "invalid_message"
	MessageTransitionReasonNotExecutor        = "not_executor_for_destination"
	MessageTransitionReasonLeaderElection     = "leader_election_failed"
	MessageTransitionReasonDataNotReady       = "data_not_ready"
	MessageTransitionReasonExecutionContended = "execution_contended"
	MessageTransitionReasonRemoteChainCursed  = "remote_chain_cursed"
	MessageTransitionReasonCurseStateUnknown  = "curse_state_unknown"
	MessageTransitionReasonAlreadyExecuted    = "already_executed"
	MessageTransitionReasonNoVerifierResults  = "no_verifier_results"
	MessageTransitionReasonNotDefaultExecutor = "not_default_executor"
	MessageTransitionReasonQuorumNotMet       = "quorum_not_met"
	MessageTransitionReasonPollerNotReady     = "poller_not_ready"
	MessageTransitionReasonReaderUnhealthy    = "reader_unhealthy"
	MessageTransitionReasonHonestAttempt      = "honest_attempt_exists"
	MessageTransitionReasonNotRetrier         = "not_designated_retrier"

	MessageFailureClassInvalidMessage       = "invalid_message"
	MessageFailureClassExecutionStateRead   = "execution_state_read_failed"
	MessageFailureClassVerificationDataRead = "verification_data_read_failed"
	MessageFailureClassQuorumImpossible     = "quorum_impossible"
	MessageFailureClassPermanentRejection   = "permanent_rejection"
	MessageFailureClassQuorumNotMet         = "quorum_not_met"
	MessageFailureClassHonestAttemptCheck   = "honest_attempt_check_failed"
	MessageFailureClassMessageEncoding      = "message_encoding_failed"
	MessageFailureClassTransmitterRejected  = "transmitter_rejected"
	MessageFailureClassTransmission         = "transmission_failed"
	MessageFailureClassLeaderElection       = "leader_election_failed"
)

// ExecutorMetrics provides all metrics for the verifier.
type ExecutorMetrics struct {
	// Latency
	messageExecutionLatency  metric.Float64Histogram
	messageGetCCVInfoLatency metric.Float64Histogram

	// Message Processing Counters
	messagesProcessedCounter        metric.Int64Counter
	messagesProcessingErrorsCounter metric.Int64Counter
	messageGetCCVInfoErrors         metric.Int64Counter
	messageGetCCVInfoTotal          metric.Int64Counter
	messageExpiryCounter            metric.Int64Counter
	messageHeapSizeGauge            metric.Int64Gauge
	alreadyExecutedMessagesCounter  metric.Int64Counter
	messageTransitions              metric.Int64Counter
	messageFailures                 metric.Int64Counter
	messagesInFlight                metric.Int64Gauge
	messagesPending                 metric.Int64Gauge
	oldestPendingMessageAgeSeconds  metric.Float64Gauge

	// Heartbeat Metrics
	heartbeatSuccessCounter     metric.Int64Counter
	heartbeatFailureCounter     metric.Int64Counter
	allIndexersFailedCounter    metric.Int64Counter
	indexerSwitchCounter        metric.Int64Counter
	lastHeartbeatTimestampGauge metric.Int64Gauge

	// unrecoverable message failure
	unrecoverableMessageFailureCounter metric.Int64Counter

	// destination reader critical failure
	destinationReaderCriticalFailureCounter metric.Int64Counter

	// Chain curse metric
	remoteChainCursed      metric.Int64Gauge
	localChainGlobalCursed metric.Int64Gauge
}

// InitMetrics initializes all executor metrics.
func InitMetrics() (*ExecutorMetrics, error) {
	vm := &ExecutorMetrics{}
	var err error

	// Latency
	vm.messageExecutionLatency, err = beholder.GetMeter().Float64Histogram(
		"executor_message_execution_duration_seconds",
		metric.WithDescription("Full message lifecycle latency from source read to storage write"),
		metric.WithUnit("seconds"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register message e2e latency histogram: %w", err)
	}

	vm.messageGetCCVInfoLatency, err = beholder.GetMeter().Float64Histogram(
		"executor_get_ccv_info_latency_seconds",
		metric.WithDescription("Duration of the GetCCVSForMessage onchain call"),
		metric.WithUnit("seconds"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register get ccv latency histogram: %w", err)
	}

	// Message Processing Counters
	vm.messagesProcessedCounter, err = beholder.GetMeter().Int64Counter(
		"executor_message_processing_total",
		metric.WithDescription("Total number of processed messages"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register messages processed counter: %w", err)
	}
	vm.messagesProcessingErrorsCounter, err = beholder.GetMeter().Int64Counter(
		"executor_messages_processing_errors",
		metric.WithDescription("Number of messages failed to process"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register messages processing errors counter: %w", err)
	}

	vm.messageGetCCVInfoErrors, err = beholder.GetMeter().Int64Counter(
		"executor_get_ccv_info_errors",
		metric.WithDescription("Number of errored CCV info onchain calls"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register ccv info failure counter: %w", err)
	}

	vm.messageGetCCVInfoTotal, err = beholder.GetMeter().Int64Counter(
		"executor_get_ccv_info_total",
		metric.WithDescription("Total number of CCV info onchain calls"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register ccv info total counter: %w", err)
	}

	vm.messageExpiryCounter, err = beholder.GetMeter().Int64Counter(
		"executor_message_expiry_total",
		metric.WithDescription("Total number of messages expired and not attempted due to being too old"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register message expiry counter: %w", err)
	}

	vm.messageHeapSizeGauge, err = beholder.GetMeter().Int64Gauge(
		"executor_message_heap_size",
		metric.WithDescription("Current size of the heap of messages to potentially attempt"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register message heap size gauge: %w", err)
	}

	vm.alreadyExecutedMessagesCounter, err = beholder.GetMeter().Int64Counter(
		"executor_already_executed_messages_total",
		metric.WithDescription("Total number of times an executor skips a message due to it being already executed by a different executor"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register already executed messages counter: %w", err)
	}
	vm.messageTransitions, err = beholder.GetMeter().Int64Counter(
		"executor_message_transitions_total",
		metric.WithDescription("Message pipeline transitions by stage and outcome"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register message transitions counter: %w", err)
	}
	vm.messageFailures, err = beholder.GetMeter().Int64Counter(
		"executor_message_failures_total",
		metric.WithDescription("Message failures by stage, retryability, and classified cause"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register message failures counter: %w", err)
	}
	vm.messagesInFlight, err = beholder.GetMeter().Int64Gauge(
		"executor_messages_in_flight",
		metric.WithDescription("Current messages being processed by workers"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register messages in flight gauge: %w", err)
	}
	vm.messagesPending, err = beholder.GetMeter().Int64Gauge(
		"executor_messages_pending",
		metric.WithDescription("Current messages pending in the delayed execution heap"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register pending messages gauge: %w", err)
	}
	vm.oldestPendingMessageAgeSeconds, err = beholder.GetMeter().Float64Gauge(
		"executor_oldest_pending_message_age_seconds",
		metric.WithDescription("Age of the oldest message pending in the delayed execution heap"),
		metric.WithUnit("seconds"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register oldest pending message age gauge: %w", err)
	}

	// Initialize heartbeat metrics
	vm.heartbeatSuccessCounter, err = beholder.GetMeter().Int64Counter(
		"executor_indexer_heartbeat_success_total",
		metric.WithDescription("Total number of successful heartbeats sent to indexer"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register heartbeat success counter: %w", err)
	}

	vm.heartbeatFailureCounter, err = beholder.GetMeter().Int64Counter(
		"executor_indexer_heartbeat_failure_total",
		metric.WithDescription("Total number of failed heartbeats to indexer"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register heartbeat failure counter: %w", err)
	}

	vm.lastHeartbeatTimestampGauge, err = beholder.GetMeter().Int64Gauge(
		"executor_indexer_last_heartbeat_timestamp",
		metric.WithDescription("Timestamp of the last successful heartbeat sent to indexer"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register last heartbeat timestamp gauge: %w", err)
	}

	vm.remoteChainCursed, err = beholder.GetMeter().Int64Gauge(
		"executor_remote_chain_cursed",
		metric.WithDescription("Specifies if local chain considers remote chain as cursed"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register remote chain cursed gauge: %w", err)
	}

	vm.localChainGlobalCursed, err = beholder.GetMeter().Int64Gauge(
		"executor_local_chain_global_cursed",
		metric.WithDescription("Specifies if local chain has global curse"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register remote chain cursed gauge: %w", err)
	}

	vm.indexerSwitchCounter, err = beholder.GetMeter().Int64Counter(
		"executor_indexer_switch_total",
		metric.WithDescription("Total number of times we switch between indexers"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register indexer switch counter: %w", err)
	}

	vm.allIndexersFailedCounter, err = beholder.GetMeter().Int64Counter(
		"executor_all_indexers_failed_total",
		metric.WithDescription("Total number of times all indexers failed"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register all indexers failed counter: %w", err)
	}

	vm.unrecoverableMessageFailureCounter, err = beholder.GetMeter().Int64Counter(
		"executor_unrecoverable_message_failure_total",
		metric.WithDescription("Total number of unrecoverable message failures"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register unrecoverable message failure counter: %w", err)
	}

	vm.destinationReaderCriticalFailureCounter, err = beholder.GetMeter().Int64Counter(
		"executor_destination_reader_critical_failure_total",
		metric.WithDescription("Total number of destination reader health check failures"),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to register destination reader critical failure counter: %w", err)
	}

	return vm, nil
}

// MetricViews defines histogram bucket boundaries for verifier metrics.
func MetricViews() []sdkmetric.View {
	return []sdkmetric.View{
		// Execution latency from the report timestamp
		sdkmetric.NewView(
			sdkmetric.Instrument{Name: "executor_message_execution_duration_seconds"},
			sdkmetric.Stream{Aggregation: sdkmetric.AggregationExplicitBucketHistogram{
				Boundaries: []float64{1, 2, 5, 10, 15, 30, 60, 120, 180, 300, 600, 900, 1200},
			}},
		),
	}
}

var _ MetricLabeler = &ExecutorMetricLabeler{}

// ExecutorMetricLabeler wraps ExecutorMetrics with label support.
type ExecutorMetricLabeler struct {
	metrics.Labeler
	vm *ExecutorMetrics
}

// NewExecutorMetricLabeler creates a new executor metric labeler.
func NewExecutorMetricLabeler(labeler metrics.Labeler, vm *ExecutorMetrics) MetricLabeler {
	return &ExecutorMetricLabeler{
		Labeler: labeler,
		vm:      vm,
	}
}

func (v *ExecutorMetricLabeler) With(keyValues ...string) MetricLabeler {
	return &ExecutorMetricLabeler{v.Labeler.With(keyValues...), v.vm}
}

func (v *ExecutorMetricLabeler) RecordMessageExecutionLatency(ctx context.Context, duration time.Duration, destChainSelector protocol.ChainSelector) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.messageExecutionLatency.Record(ctx, duration.Seconds(), metric.WithAttributes([]attribute.KeyValue{
		attribute.String("destChainSelector", destChainSelector.String()),
		attribute.String("destChainName", destChainSelector.ChainName()),
	}...), metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementMessagesProcessing(ctx context.Context) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.messagesProcessedCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementMessagesProcessingError(ctx context.Context, retry bool) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	otelLabels = append(otelLabels, attribute.Bool("retry", retry))
	v.vm.messagesProcessingErrorsCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementMessageTransition(ctx context.Context, stage, outcome, reason string) {
	attrs := append(beholder.OtelAttributes(v.Labels).AsStringAttributes(),
		attribute.String("stage", stage),
		attribute.String("outcome", outcome),
		attribute.String("reason", reason),
	)
	v.vm.messageTransitions.Add(ctx, 1, metric.WithAttributes(attrs...))
}

func (v *ExecutorMetricLabeler) IncrementMessageFailure(ctx context.Context, stage string, retryable bool, errorClass string) {
	attrs := append(beholder.OtelAttributes(v.Labels).AsStringAttributes(),
		attribute.String("stage", stage),
		attribute.Bool("retryable", retryable),
		attribute.String("error_class", errorClass),
	)
	v.vm.messageFailures.Add(ctx, 1, metric.WithAttributes(attrs...))
}

func (v *ExecutorMetricLabeler) RecordMessagesInFlight(ctx context.Context, count int64) {
	v.vm.messagesInFlight.Record(ctx, count, metric.WithAttributes(beholder.OtelAttributes(v.Labels).AsStringAttributes()...))
}

func (v *ExecutorMetricLabeler) RecordMessagesPending(ctx context.Context, count int64) {
	v.vm.messagesPending.Record(ctx, count, metric.WithAttributes(beholder.OtelAttributes(v.Labels).AsStringAttributes()...))
}

func (v *ExecutorMetricLabeler) RecordOldestPendingMessageAge(ctx context.Context, age time.Duration) {
	v.vm.oldestPendingMessageAgeSeconds.Record(ctx, age.Seconds(), metric.WithAttributes(beholder.OtelAttributes(v.Labels).AsStringAttributes()...))
}

func (v *ExecutorMetricLabeler) RecordOfframpGetCCVsForMessageLatency(ctx context.Context, duration time.Duration, destChainSelector protocol.ChainSelector) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.messageGetCCVInfoLatency.Record(ctx, duration.Seconds(), metric.WithAttributes([]attribute.KeyValue{
		attribute.String("destChainSelector", destChainSelector.String()),
		attribute.String("destChainName", destChainSelector.ChainName()),
	}...), metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementOfframpGetCCVsForMessageFailure(ctx context.Context, destChainSelector protocol.ChainSelector) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.messageGetCCVInfoErrors.Add(ctx, 1, metric.WithAttributes([]attribute.KeyValue{
		attribute.String("destChainSelector", destChainSelector.String()),
		attribute.String("destChainName", destChainSelector.ChainName()),
	}...), metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementExpiredMessages(ctx context.Context) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.messageExpiryCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) RecordMessageHeapSize(ctx context.Context, size int64) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.messageHeapSizeGauge.Record(ctx, size, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementAlreadyExecutedMessages(ctx context.Context) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.alreadyExecutedMessagesCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementHeartbeatSuccess(ctx context.Context) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.heartbeatSuccessCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementHeartbeatFailure(ctx context.Context) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.heartbeatFailureCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) SetLastHeartbeatTimestamp(ctx context.Context, timestamp int64) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.lastHeartbeatTimestampGauge.Record(ctx, timestamp, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementIndexerSwitch(ctx context.Context) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.indexerSwitchCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementAllIndexersFailed(ctx context.Context) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.allIndexersFailedCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementUnrecoverableMessageFailure(ctx context.Context) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	v.vm.unrecoverableMessageFailureCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) IncrementDestinationReaderCriticalFailure(ctx context.Context, destChainSelector protocol.ChainSelector) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	otelLabels = append(otelLabels,
		attribute.String("destChainSelector", destChainSelector.String()),
		attribute.String("destChainName", destChainSelector.ChainName()),
	)
	v.vm.destinationReaderCriticalFailureCounter.Add(ctx, 1, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) SetRemoteChainCursed(ctx context.Context, localSelector, remoteSelector protocol.ChainSelector, cursed bool) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	otelLabels = append(otelLabels,
		attribute.String("localSelector", localSelector.String()),
		attribute.String("localChainName", localSelector.ChainName()),
		attribute.String("remoteSelector", remoteSelector.String()),
		attribute.String("remoteChainName", remoteSelector.ChainName()),
	)
	var cursedInt int64
	if cursed {
		cursedInt = 1
	}
	v.vm.remoteChainCursed.Record(ctx, cursedInt, metric.WithAttributes(otelLabels...))
}

func (v *ExecutorMetricLabeler) SetLocalChainGlobalCursed(ctx context.Context, localSelector protocol.ChainSelector, globalCurse bool) {
	otelLabels := beholder.OtelAttributes(v.Labels).AsStringAttributes()
	otelLabels = append(otelLabels,
		attribute.String("localSelector", localSelector.String()),
		attribute.String("localChainName", localSelector.ChainName()),
	)
	var cursedInt int64
	if globalCurse {
		cursedInt = 1
	}
	v.vm.localChainGlobalCursed.Record(ctx, cursedInt, metric.WithAttributes(otelLabels...))
}
