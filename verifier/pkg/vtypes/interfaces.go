package vtypes

import (
	"context"
	"time"

	"github.com/smartcontractkit/chainlink-ccv/common"
	commonmetrics "github.com/smartcontractkit/chainlink-ccv/common/metrics"
	"github.com/smartcontractkit/chainlink-ccv/common/monitoring/tracing"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
)

// MessageSigner defines the interface for signing data.
// TODO: revisit this, shouldn't be ECDSA specific?
type MessageSigner interface {
	// Sign returns an ECDSA signature that is 65 bytes long (R + S + V).
	Sign(data []byte) (signed []byte, err error)
}

// VerificationResult contains the result of verifying a single message.
type VerificationResult struct {
	Result *protocol.VerifierNodeResult
	Error  *VerificationError
}

// Verifier defines the interface for message verification logic.
type Verifier interface {
	// VerifyMessages performs verification of a batch of messages.
	// Returns a slice of VerificationResult containing both successful results and errors.
	// The caller is responsible for handling successful results (e.g., adding them to a batcher)
	// and handling errors (e.g., retrying or logging).
	VerifyMessages(ctx context.Context, tasks []VerificationTask) []VerificationResult
}

// TaskValidator is an optional companion to Verifier, implemented by verifiers that can tell,
// without signing, that they are going to reject a task. A decorator in front of the verifier
// uses it to skip work on a task that is not going to be signed regardless of what the
// decorator does. Verifier implementations are not required to provide it.
//
// "Validate" and "verify" name the two halves of one operation here, not two different opinions
// about the task: ValidateTask is the part of VerifyMessages that can run without the signer, and
// VerifyMessages is that part plus signing. They are not alternatives and a caller does not choose
// between them.
//
// An implementation must run these checks out of the same code its VerifyMessages runs, so that
// ValidateTask returning nil never accepts more than VerifyMessages accepts. A second copy of
// the checks that drifted from the first would let a decorator skip its work on a task that
// verification then goes on to sign, which for the policy gate means signing a message the
// operator's endpoint was never asked about.
type TaskValidator interface {
	// ValidateTask returns nil when the task passes every check that does not require signing.
	// A non-nil error is the error VerifyMessages would attach to this task's result.
	ValidateTask(task *VerificationTask) error
}

// MessageLatencyTracker defines the interface for tracking message latencies from with the verifier.
type MessageLatencyTracker interface {
	// MarkMessageAsSeen records the time a message was first seen for latency tracking.
	MarkMessageAsSeen(task *VerificationTask)
	// TrackMessageLatencies computes and records latencies for a batch of messages that have been processed.
	// Message has to be marked as seen before calling this method. Otherwise, latency won't be recorded.
	TrackMessageLatencies(ctx context.Context, messages []protocol.VerifierNodeResult)
}

// Monitoring provides all core monitoring functionality for the verifier.
// ServiceMetrics is embedded so that common service-level metrics (e.g. ccip_service_started)
// and any future ones are part of this interface without changing it.
type Monitoring interface {
	// Metrics returns the metrics labeler for the verifier.
	Metrics() MetricLabeler
	// Tracing returns the per-message tracer for the verifier.
	Tracing() tracing.Tracing
	commonmetrics.ServiceMetrics
}

type FinalityCheckerMetrics interface {
	// SetVerifierFinalityViolated sets value 1 if finality violated
	SetVerifierFinalityViolated(ctx context.Context, selector protocol.ChainSelector, violated bool)
}

// MetricLabeler provides all metric recording functionality for the verifier.
type MetricLabeler interface {
	FinalityCheckerMetrics
	common.CurseCheckerMetrics
	common.MessageRulesCheckerMetrics

	// With returns a new metrics labeler with the given key-value pairs.
	With(keyValues ...string) MetricLabeler

	// E2E - North Star Metric

	// RecordMessageE2ELatency records the full message lifecycle latency from source read to storage write.
	RecordMessageE2ELatency(ctx context.Context, duration time.Duration)

	// Message processing counters

	// IncrementMessagesProcessed increments the counter for successfully processed messages.
	IncrementMessagesProcessed(ctx context.Context)
	// IncrementMessagesVerificationFailed increments the counter for failed message verifications.
	IncrementMessagesVerificationFailed(ctx context.Context)
	// IncrementMessageTransition records a bounded pipeline stage transition.
	IncrementMessageTransition(ctx context.Context, stage, outcome, reason string)
	// IncrementMessageFailure records a bounded classified message failure.
	IncrementMessageFailure(ctx context.Context, stage string, retryable bool, errorClass string)
	// RecordMessagesInFlight records current work in a pipeline state.
	RecordMessagesInFlight(ctx context.Context, state string, count int64)
	// RecordOldestMessageAge records the age of the oldest work in a pipeline state.
	RecordOldestMessageAge(ctx context.Context, state string, age time.Duration)

	// Fine-grained latency breakdown for debugging

	// RecordMessageVerificationDuration records the duration of the full VerifyMessage operation.
	RecordMessageVerificationDuration(ctx context.Context, duration time.Duration)
	// RecordStorageWriteDuration records the duration of writing to offchain storage.
	RecordStorageWriteDuration(ctx context.Context, duration time.Duration)
	// RecordVerificationQueueLatency records the time a message spent in the verification queue (push to poll).
	RecordVerificationQueueLatency(ctx context.Context, duration time.Duration)

	// Queue health metrics

	// RecordTaskVerificationQueueSize records the current size of the task verification queue.
	RecordTaskVerificationQueueSize(ctx context.Context, size int64)
	// RecordStorageWriteQueueSize records the current size of the storage write queue.
	RecordStorageWriteQueueSize(ctx context.Context, size int64)

	// Error tracking

	// IncrementStorageWriteErrors increments the counter for storage write errors.
	IncrementStorageWriteErrors(ctx context.Context)
	// IncrementTaskVerificationPermanentErrors increments the counter for non-retryable verification errors.
	IncrementTaskVerificationPermanentErrors(ctx context.Context)

	// IncrementCriticalSourceInvariantViolations increments when encoded source-chain data disagrees with configured on-chain facts (e.g. onRamp in message vs observed contract).
	IncrementCriticalSourceInvariantViolations(ctx context.Context)

	// Heartbeat tracking

	// IncrementHeartbeatsSent increments the counter for successfully sent heartbeats.
	IncrementHeartbeatsSent(ctx context.Context)
	// IncrementHeartbeatsFailed increments the counter for failed heartbeat attempts.
	IncrementHeartbeatsFailed(ctx context.Context)
	// RecordHeartbeatDuration records the duration of a heartbeat request.
	RecordHeartbeatDuration(ctx context.Context, duration time.Duration)
	// SetVerifierHeartbeatTimestamp sets the timestamp from the heartbeat response.
	SetVerifierHeartbeatTimestamp(ctx context.Context, timestamp int64)
	// SetVerifierHeartbeatSentChainHeads sets the block height sent in the heartbeat request for a chain.
	SetVerifierHeartbeatSentChainHeads(ctx context.Context, blockHeight uint64)
	// SetVerifierHeartbeatChainHeads sets the block height for a chain from the heartbeat response.
	SetVerifierHeartbeatChainHeads(ctx context.Context, blockHeight uint64)
	// SetVerifierHeartbeatScore sets the score for a chain from the heartbeat response.
	SetVerifierHeartbeatScore(ctx context.Context, score float64)

	// Chain state tracking (for multi-chain monitoring)

	// RecordSourceChainLatestBlock records the latest block number for a source chain.
	RecordSourceChainLatestBlock(ctx context.Context, blockNum int64)
	// RecordSourceChainFinalizedBlock records the latest finalized block number for a source chain.
	RecordSourceChainFinalizedBlock(ctx context.Context, blockNum int64)
	// RecordSourceChainSafeBlock records the latest safe block number for a source chain.
	RecordSourceChainSafeBlock(ctx context.Context, blockNum int64)
	// RecordReorgTrackedSeqNums records the number of sequence numbers being tracked due to reorg.
	RecordReorgTrackedSeqNums(ctx context.Context, count int64)
	// SetSourceReaderState records the current one-hot source reader state.
	SetSourceReaderState(ctx context.Context, state string)
	// SetSourceReaderLastSuccessfulPollTimestamp records when source polling last succeeded.
	SetSourceReaderLastSuccessfulPollTimestamp(ctx context.Context, timestamp int64)
	// SetSourceReaderLastProcessedFinalizedBlock records the last finalized block processed by the source reader.
	SetSourceReaderLastProcessedFinalizedBlock(ctx context.Context, blockNum int64)
	// RecordSourceChainBlock records a source chain head block number; head is latest, safe or finalized.
	RecordSourceChainBlock(ctx context.Context, head string, blockNum uint64)
	// RecordSourceReaderBlock records a source reader block position, e.g. finalized_checkpoint.
	RecordSourceReaderBlock(ctx context.Context, position string, blockNum uint64)

	// HTTP API metrics

	// IncrementActiveRequestsCounter increments the active requests counter.
	IncrementActiveRequestsCounter(ctx context.Context)
	// IncrementHTTPRequestCounter increments the HTTP request counter.
	IncrementHTTPRequestCounter(ctx context.Context)
	// DecrementActiveRequestsCounter decrements the active requests counter.
	DecrementActiveRequestsCounter(ctx context.Context)
	// RecordHTTPRequestDuration records the HTTP request duration.
	RecordHTTPRequestDuration(ctx context.Context, duration time.Duration, path, method string, status int)

	// Storage query metrics

	// RecordStorageQueryDuration records the duration of a storage query operation.
	RecordStorageQueryDuration(ctx context.Context, method string, duration time.Duration)

	// Token verifier (attestation fetching) metrics

	// RecordTokenAttestationDuration records the time spent fetching + decoding
	// an attestation for a single message. provider is "cctp" or "lombard".
	RecordTokenAttestationDuration(ctx context.Context, provider string, duration time.Duration)
	// IncrementTokenAttestationFetch records the outcome of an attestation fetch
	// attempt for a single message. provider is "cctp" or "lombard"; outcome is
	// one of the monitoring.TokenAttestationFetchOutcome* constants.
	IncrementTokenAttestationFetch(ctx context.Context, provider, outcome string)

	// Token verifier HTTP client (outbound attestation API) metrics.
	// provider is "cctp" or "lombard"; outcome is one of success, rate_limited,
	// not_ready, timeout, error.

	// IncrementTokenHTTPActiveRequests increments active outbound attestation HTTP requests.
	IncrementTokenHTTPActiveRequests(ctx context.Context, provider string)
	// DecrementTokenHTTPActiveRequests decrements active outbound attestation HTTP requests.
	DecrementTokenHTTPActiveRequests(ctx context.Context, provider string)
	// IncrementTokenHTTPRateLimited increments the number of outbound attestation HTTP requests
	// that were dropped or delayed due to API rate limiting.
	IncrementTokenHTTPRateLimited(ctx context.Context, provider, method string)
	// RecordTokenHTTPRequest records an outbound attestation HTTP request and its outcome.
	RecordTokenHTTPRequest(ctx context.Context, provider, method, outcome string, status int, duration time.Duration)
	// RecordTokenHTTPCooldownSeconds records how long until the outbound attestation
	// API cools down (0 if not currently cooling down).
	RecordTokenHTTPCooldownSeconds(ctx context.Context, provider string, cooldown time.Duration)

	// Policy hook (outbound policy endpoint) metrics

	// RecordPolicyHTTPRequestDuration records how long one call to the operator's policy
	// endpoint took. outcome is one of the monitoring.MessageTransitionOutcomePolicy* constants
	// the stage's transition counter uses; policy_skipped never occurs here because a skipped
	// task makes no call. A slow endpoint that is not yet timing out is invisible on the
	// outcome counters, which is what this histogram is for.
	RecordPolicyHTTPRequestDuration(ctx context.Context, outcome string, duration time.Duration)
}
