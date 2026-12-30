package verifier

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-common/pkg/services"
	"github.com/smartcontractkit/chainlink-common/pkg/sqlutil"

	"github.com/smartcontractkit/chainlink-ccv/common"
	"github.com/smartcontractkit/chainlink-ccv/integration/pkg/heartbeatclient"
	"github.com/smartcontractkit/chainlink-ccv/internal/mocks"
	"github.com/smartcontractkit/chainlink-ccv/pkg/chainaccess"
	"github.com/smartcontractkit/chainlink-ccv/protocol"

	"github.com/smartcontractkit/chainlink-ccv/common/jobqueue"
	vcommon "github.com/smartcontractkit/chainlink-ccv/verifier/pkg/common"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/heartbeat"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/sourcereader"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/storagewriter"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/taskverifier"
	"github.com/smartcontractkit/chainlink-ccv/verifier/testutil"
	"github.com/smartcontractkit/chainlink-common/pkg/beholder"

	"github.com/smartcontractkit/chainlink-ccv/common/monitoring/tracing"
)

// WaitForMessagesInStorage waits for the specified number of messages to be processed.
// Since messages are batched, we can't rely on one notification per message.
// Instead, we poll the storage to check if the expected count has been reached.
func WaitForMessagesInStorage(t *testing.T, storage *vcommon.InMemoryOffchainStorage, count int) {
	timeout := time.After(30 * time.Second)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-timeout:
			require.FailNow(t, "Timeout waiting for messages", "expected %d messages, got %d", count, storage.GetTotalCount())
		case <-ticker.C:
			if storage.GetTotalCount() >= count {
				return
			}
		}
	}
}

// MockSourceReaderSetup contains a mock source Reader and its Channel.
type MockSourceReaderSetup struct {
	Reader  *mocks.MockSourceReader
	Channel chan protocol.MessageSentEvent
}

// SetupMockSourceReader creates a mock source Reader with expectations.
func SetupMockSourceReader(t *testing.T) *MockSourceReaderSetup {
	mockReader := mocks.NewMockSourceReader(t)
	channel := make(chan protocol.MessageSentEvent, 10)

	mockReader.EXPECT().GetRMNCursedSubjects(mock.Anything).Return(nil, nil).Maybe()

	// Mock GetBlocksHeaders to return proper block headers for the reorg detector
	// The reorg detector builds an initial tail from finalized to latest block
	mockReader.EXPECT().GetBlocksHeaders(mock.Anything, mock.Anything).RunAndReturn(
		func(ctx context.Context, blockNumbers []uint64) (map[uint64]protocol.BlockHeader, error) {
			headers := make(map[uint64]protocol.BlockHeader)
			for _, blockNum := range blockNumbers {
				headers[blockNum] = protocol.BlockHeader{
					Number:     blockNum,
					Hash:       protocol.Bytes32{byte(blockNum % 256)},
					ParentHash: protocol.Bytes32{byte((blockNum - 1) % 256)},
					Timestamp:  time.Now(),
				}
			}
			return headers, nil
		},
	).Maybe()

	return &MockSourceReaderSetup{
		Reader:  mockReader,
		Channel: channel,
	}
}

func (msrs *MockSourceReaderSetup) ExpectFetchMessageSentEvent(maybeVerificationTask bool) {
	call := msrs.Reader.EXPECT().FetchMessageSentEvents(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(func(ctx context.Context, b, b2 uint64) ([]protocol.MessageSentEvent, error) {
		var events []protocol.MessageSentEvent
		for {
			select {
			case event := <-msrs.Channel:
				events = append(events, event)
			default:
				return events, nil
			}
		}
	})
	if maybeVerificationTask {
		call.Maybe()
	}
}

// noopMonitoring is a simple noop monitoring implementation for tests.
type noopMonitoring struct{}

func (m *noopMonitoring) Metrics() MetricLabeler                                           { return &noopMetricLabeler{} }
func (m *noopMonitoring) Tracing() Tracing                                                 { return tracing.NewTracing(beholder.GetTracer()) }
func (m *noopMonitoring) RecordServiceStarted(context.Context)                             {}
func (m *noopMonitoring) RecordChainHealthy(context.Context, protocol.ChainSelector, bool) {}

type noopMetricLabeler struct{}

func (m *noopMetricLabeler) With(keyValues ...string) MetricLabeler                              { return m }
func (m *noopMetricLabeler) RecordMessageE2ELatency(ctx context.Context, duration time.Duration) {}
func (m *noopMetricLabeler) IncrementMessagesProcessed(ctx context.Context)                      {}
func (m *noopMetricLabeler) IncrementMessagesVerificationFailed(ctx context.Context)             {}
func (m *noopMetricLabeler) IncrementMessageTransition(context.Context, string, string, string)  {}
func (m *noopMetricLabeler) IncrementMessageFailure(context.Context, string, bool, string)       {}
func (m *noopMetricLabeler) RecordMessagesInFlight(context.Context, string, int64)               {}
func (m *noopMetricLabeler) RecordOldestMessageAge(context.Context, string, time.Duration)       {}
func (m *noopMetricLabeler) RecordMessageVerificationDuration(ctx context.Context, duration time.Duration) {
}
func (m *noopMetricLabeler) RecordStorageWriteDuration(ctx context.Context, duration time.Duration) {}
func (m *noopMetricLabeler) RecordVerificationQueueLatency(ctx context.Context, duration time.Duration) {
}
func (m *noopMetricLabeler) RecordTaskVerificationQueueSize(ctx context.Context, size int64)     {}
func (m *noopMetricLabeler) RecordStorageWriteQueueSize(ctx context.Context, size int64)         {}
func (m *noopMetricLabeler) IncrementStorageWriteErrors(ctx context.Context)                     {}
func (m *noopMetricLabeler) IncrementTaskVerificationPermanentErrors(ctx context.Context)        {}
func (m *noopMetricLabeler) IncrementCriticalSourceInvariantViolations(ctx context.Context)      {}
func (m *noopMetricLabeler) RecordSourceChainLatestBlock(ctx context.Context, blockNum int64)    {}
func (m *noopMetricLabeler) RecordSourceChainFinalizedBlock(ctx context.Context, blockNum int64) {}
func (m *noopMetricLabeler) RecordSourceChainSafeBlock(ctx context.Context, blockNum int64)      {}
func (m *noopMetricLabeler) RecordReorgTrackedSeqNums(ctx context.Context, count int64)          {}
func (m *noopMetricLabeler) SetSourceReaderState(context.Context, string)                        {}
func (m *noopMetricLabeler) SetSourceReaderLastSuccessfulPollTimestamp(context.Context, int64)   {}
func (m *noopMetricLabeler) SetSourceReaderLastProcessedFinalizedBlock(context.Context, int64)   {}
func (m *noopMetricLabeler) RecordSourceChainBlock(context.Context, string, uint64)              {}
func (m *noopMetricLabeler) RecordSourceReaderBlock(context.Context, string, uint64)             {}

func (m *noopMetricLabeler) SetVerifierFinalityViolated(ctx context.Context, selector protocol.ChainSelector, violated bool) {
}

func (m *noopMetricLabeler) SetRemoteChainCursed(ctx context.Context, localSelector, remoteSelector protocol.ChainSelector, cursed bool) {
}

func (m *noopMetricLabeler) SetLocalChainGlobalCursed(ctx context.Context, localSelector protocol.ChainSelector, globalCurse bool) {
}

func (m *noopMetricLabeler) SetMessageDisablementRulesRefreshFailure(context.Context, int64) {}
func (m *noopMetricLabeler) RecordMessageDisablementRulesMismatch(context.Context)           {}

func (m *noopMetricLabeler) IncrementHeartbeatsSent(ctx context.Context)                           {}
func (m *noopMetricLabeler) IncrementHeartbeatsFailed(ctx context.Context)                         {}
func (m *noopMetricLabeler) RecordHeartbeatDuration(ctx context.Context, duration time.Duration)   {}
func (m *noopMetricLabeler) SetVerifierHeartbeatTimestamp(ctx context.Context, timestamp int64)    {}
func (m *noopMetricLabeler) SetVerifierHeartbeatSentChainHeads(ctx context.Context, height uint64) {}
func (m *noopMetricLabeler) SetVerifierHeartbeatChainHeads(ctx context.Context, height uint64)     {}
func (m *noopMetricLabeler) SetVerifierHeartbeatScore(ctx context.Context, score float64)          {}
func (m *noopMetricLabeler) IncrementActiveRequestsCounter(ctx context.Context)                    {}
func (m *noopMetricLabeler) IncrementHTTPRequestCounter(ctx context.Context)                       {}
func (m *noopMetricLabeler) DecrementActiveRequestsCounter(ctx context.Context)                    {}
func (m *noopMetricLabeler) RecordHTTPRequestDuration(ctx context.Context, duration time.Duration, path, method string, status int) {
}

func (m *noopMetricLabeler) RecordStorageQueryDuration(ctx context.Context, method string, duration time.Duration) {
}

func (m *noopMetricLabeler) RecordTokenAttestationDuration(context.Context, string, time.Duration) {
}

func (m *noopMetricLabeler) IncrementTokenAttestationFetch(context.Context, string, string) {
}

func (m *noopMetricLabeler) IncrementTokenHTTPActiveRequests(context.Context, string) {
}

func (m *noopMetricLabeler) DecrementTokenHTTPActiveRequests(context.Context, string) {
}

func (m *noopMetricLabeler) IncrementTokenHTTPRateLimited(context.Context, string, string) {
}

func (m *noopMetricLabeler) RecordTokenHTTPRequest(context.Context, string, string, string, int, time.Duration) {
}

func (m *noopMetricLabeler) RecordTokenHTTPCooldownSeconds(context.Context, string, time.Duration) {
}

func (m *noopMetricLabeler) RecordPolicyHTTPRequestDuration(context.Context, string, time.Duration) {
}

// TestVerifier keeps track of all processed messages for testing.
type TestVerifier struct {
	processedTasks []VerificationTask
	mu             sync.RWMutex
}

func NewTestVerifier() *TestVerifier {
	return &TestVerifier{
		processedTasks: make([]VerificationTask, 0),
	}
}

func (t *TestVerifier) VerifyMessages(
	_ context.Context,
	tasks []VerificationTask,
) []VerificationResult {
	t.mu.Lock()
	t.processedTasks = append(t.processedTasks, tasks...)
	t.mu.Unlock()

	results := make([]VerificationResult, 0, len(tasks))

	// Create mock CCV node data for each task
	for _, verificationTask := range tasks {
		messageID, _ := verificationTask.Message.MessageID()

		// Parse receipt structure to extract CCV addresses and executor address
		var ccvAddresses []protocol.UnknownAddress
		var executorAddress protocol.UnknownAddress
		if len(verificationTask.ReceiptBlobs) > 0 {
			// Calculate number of CCV blobs and token transfers from message
			numTokenTransfers := 0
			if verificationTask.Message.TokenTransferLength > 0 {
				numTokenTransfers = 1
			}
			numCCVBlobs := len(verificationTask.ReceiptBlobs) - numTokenTransfers - 2

			receiptStructure, err := protocol.ParseReceiptStructure(
				verificationTask.ReceiptBlobs,
				numCCVBlobs,
				numTokenTransfers,
			)
			if err == nil {
				ccvAddresses = receiptStructure.CCVAddresses
				executorAddress = receiptStructure.ExecutorAddress
			}
		}

		ccvNodeData := protocol.VerifierNodeResult{
			MessageID:       messageID,
			Message:         verificationTask.Message,
			CCVVersion:      []byte("mock-version"),
			CCVAddresses:    ccvAddresses,
			ExecutorAddress: executorAddress,
			Signature:       []byte("mock-signature"),
		}

		results = append(results, VerificationResult{
			Result: &ccvNodeData,
		})
	}

	return results
}

func (t *TestVerifier) GetProcessedTaskCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.processedTasks)
}

func (t *TestVerifier) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.processedTasks = make([]VerificationTask, 0)
}

func (t *TestVerifier) GetProcessedTasks() []VerificationTask {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return append([]VerificationTask(nil), t.processedTasks...)
}

// NoopStorage for testing.
type NoopStorage struct{}

func (m *NoopStorage) WriteCCVNodeData(ctx context.Context, data []protocol.VerifierNodeResult) ([]protocol.WriteResult, error) {
	results := make([]protocol.WriteResult, len(data))
	for i, d := range data {
		results[i] = protocol.WriteResult{
			Input:     d,
			Status:    protocol.WriteSuccess,
			Error:     nil,
			Retryable: false,
		}
	}
	return results, nil
}

func hashFromNumber(n uint64) protocol.Bytes32 {
	var h protocol.Bytes32
	binary.BigEndian.PutUint64(h[:], n)
	return h
}

// createTestMessageSentEvents creates a batch of MessageSentEvent for testing.
func createTestMessageSentEvents(
	t *testing.T,
	startNonce uint64,
	chainSelector, destChain protocol.ChainSelector,
	blockNumbers []uint64,
) []protocol.MessageSentEvent {
	t.Helper()

	// Create test CCV and executor addresses matching those in CreateTestMessage
	ccvAddr := make([]byte, 20)
	ccvAddr[0] = 0x11 // Must match CreateTestMessage

	executorAddr := make([]byte, 20)
	executorAddr[0] = 0x22 // Must match CreateTestMessage

	routerAddr := make([]byte, 20)
	routerAddr[0] = 0x44

	events := make([]protocol.MessageSentEvent, len(blockNumbers))
	for i, blockNum := range blockNumbers {
		sequenceNumber := startNonce + uint64(i)
		message := testutil.CreateTestMessage(t, protocol.SequenceNumber(sequenceNumber), chainSelector, destChain, 0, 300_000)
		messageID, _ := message.MessageID()

		events[i] = protocol.MessageSentEvent{
			MessageID: messageID,
			Message:   message,
			Receipts: []protocol.ReceiptWithBlob{
				{
					Issuer: protocol.UnknownAddress(ccvAddr),
					Blob:   []byte("receipt1"),
				}, // CCV receipt
				{
					Issuer: protocol.UnknownAddress(executorAddr),
					Blob:   []byte{},
				}, // Executor receipt
				{
					Issuer: protocol.UnknownAddress(routerAddr),
					Blob:   []byte("router-blob"),
				}, // Network fee receipt
			},
			BlockNumber: blockNum,
		}
	}
	return events
}

// NewCoordinatorWithFastWakeup creates a coordinator with services pre-initialized and a short queue
// fallback interval for testing.
// Unlike NewCoordinator/NewCoordinatorWithDetector, it does not set initFn: all services (curse detector, source readers,
// task verifier, storage writer, optional heartbeat) are built in the constructor. Start(ctx) therefore skips init
// and only starts the already-constructed services. Use this for DB-backed tests that need responsive queue processing
// without running deferred init (e.g. filterConfiguredSourceReaders) at Start time.
func NewCoordinatorWithFastWakeup(
	lggr logger.Logger,
	verifier Verifier,
	sourceReaders map[protocol.ChainSelector]chainaccess.SourceReader,
	storage protocol.CCVNodeDataWriter,
	config CoordinatorConfig,
	messageTracker MessageLatencyTracker,
	monitoring Monitoring,
	chainStatusManager protocol.ChainStatusManager,
	heartbeatClient heartbeatclient.HeartbeatSender,
	ds sqlutil.DataSource,
	wakeupInterval time.Duration,
) (*Coordinator, error) {
	if ds == nil {
		return nil, errors.New("db is required; in-memory implementations are no longer supported")
	}
	if verifier == nil {
		return nil, errors.New("verifier is required")
	}

	lggr = logger.With(lggr, "verifierID", config.VerifierID)

	configuredSourceReaders, err := filterConfiguredSourceReaders(context.Background(), lggr, config, sourceReaders, chainStatusManager)
	if err != nil {
		return nil, fmt.Errorf("failed to filter configured source readers: %w", err)
	}
	if len(configuredSourceReaders) == 0 {
		return nil, errors.New("no configured/initialized chain sources, nothing to coordinate")
	}

	curseDetector, err := createCurseDetector(lggr, config, nil, configuredSourceReaders, monitoring.Metrics())
	if err != nil {
		return nil, fmt.Errorf("failed to create curse detector: %w", err)
	}

	dbSRS, taskVerifierProcessor, storageWriterProcessor, durableErr := createDurableProcessorsWithWakeupInterval(
		lggr, ds, config, verifier, monitoring, configuredSourceReaders, chainStatusManager, curseDetector, messageTracker, storage, wakeupInterval,
	)
	if durableErr != nil {
		return nil, durableErr
	}

	sourceReaderServices := make(map[protocol.ChainSelector]services.Service)
	for chainSelector, srs := range dbSRS {
		sourceReaderServices[chainSelector] = srs
	}

	var heartbeatReporter *heartbeat.Reporter
	if heartbeatClient != nil && config.HeartbeatInterval > 0 {
		allSelectors := make([]protocol.ChainSelector, 0, len(sourceReaders))
		for selector := range sourceReaders {
			allSelectors = append(allSelectors, selector)
		}

		heartbeatReporter, err = heartbeat.NewReporter(
			logger.With(lggr, "component", "HeartbeatReporter"),
			chainStatusManager,
			heartbeatClient,
			allSelectors,
			config.VerifierID,
			config.HeartbeatInterval,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to create heartbeat reporter: %w", err)
		}
	}

	return &Coordinator{
		lggr:                   lggr,
		verifierID:             config.VerifierID,
		sourceReaderServices:   sourceReaderServices,
		curseDetector:          curseDetector,
		taskVerifierProcessor:  taskVerifierProcessor,
		storageWriterProcessor: storageWriterProcessor,
		heartbeatReporter:      heartbeatReporter,
		monitoring:             monitoring,
	}, nil
}

// createDurableProcessorsWithWakeupInterval creates durable processors whose queue fallback
// poll is short, so a test does not wait on the production interval.
func createDurableProcessorsWithWakeupInterval(
	lggr logger.Logger,
	ds sqlutil.DataSource,
	config CoordinatorConfig,
	verifier Verifier,
	monitoring Monitoring,
	configuredSourceReaders map[protocol.ChainSelector]chainaccess.SourceReader,
	chainStatusManager protocol.ChainStatusManager,
	curseDetector common.CurseCheckerService,
	messageTracker MessageLatencyTracker,
	storage protocol.CCVNodeDataWriter,
	wakeupInterval time.Duration,
) (map[protocol.ChainSelector]*sourcereader.Service, services.Service, services.Service, error) {
	taskQueue, err := jobqueue.NewPostgresJobQueue[VerificationTask](
		ds,
		jobqueue.QueueConfig{
			Name:          TaskVerifierJobsTableName,
			OwnerID:       config.VerifierID,
			RetryDuration: taskQueueRetryDuration,
			LockDuration:  taskQueueLockDuration,
		},
		logger.With(lggr, "component", "task_queue"),
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create task queue: %w", err)
	}

	resultQueue, err := jobqueue.NewPostgresJobQueue[protocol.VerifierNodeResult](
		ds,
		jobqueue.QueueConfig{
			Name:          StorageWriterJobsTableName,
			OwnerID:       config.VerifierID,
			RetryDuration: resultQueueRetryDuration,
			LockDuration:  resultQueueLockDuration,
		},
		logger.With(lggr, "component", "result_queue"),
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create result queue: %w", err)
	}

	sourceReadersDB, _, err := createSourceReadersDB(
		lggr, config, chainStatusManager, curseDetector, monitoring, configuredSourceReaders, taskQueue, common.AllowAllMessagesChecker{}, nil, nil,
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create DB source reader services: %w", err)
	}

	taskVerifierProcessor, err := taskverifier.NewProcessor(
		lggr,
		config.VerifierID,
		verifier,
		monitoring,
		messageTracker,
		taskQueue,
		resultQueue,
		config.StorageBatchSize,
		taskverifier.WithPendingFallbackInterval(wakeupInterval),
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create task verifier processor DB: %w", err)
	}

	storageWriterProcessor, err := storagewriter.NewProcessor(
		lggr,
		config.VerifierID,
		monitoring,
		messageTracker,
		storage,
		resultQueue,
		config,
		storagewriter.WithPendingFallbackInterval(wakeupInterval),
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create storage writer processor DB: %w", err)
	}

	return sourceReadersDB, taskVerifierProcessor, storageWriterProcessor, nil
}
