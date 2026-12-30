package heartbeat

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/smartcontractkit/chainlink-ccv/integration/pkg/heartbeatclient"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/monitoring"
	verifier "github.com/smartcontractkit/chainlink-ccv/verifier/pkg/vtypes"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-common/pkg/services"
)

const (
	// DefaultHeartbeatInterval is how often to send heartbeat with chain statuses to aggregator.
	DefaultHeartbeatInterval = 10 * time.Second
)

// Reporter periodically reads chain statuses and sends them to the aggregator via heartbeat.
type Reporter struct {
	services.StateMachine
	stopCh services.StopChan
	wg     sync.WaitGroup

	logger             logger.Logger
	chainStatusManager protocol.ChainStatusManager
	heartbeatClient    heartbeatclient.HeartbeatSender
	allSelectors       []protocol.ChainSelector
	verifierID         string
	interval           time.Duration
	// metrics records the sent position per chain; nil records nothing.
	metrics verifier.MetricLabeler
}

// ReporterOption customizes NewReporter.
type ReporterOption func(*Reporter)

// WithMetrics records the block height of each delivered heartbeat as the finalized_sent position.
func WithMetrics(metrics verifier.MetricLabeler) ReporterOption {
	return func(hr *Reporter) { hr.metrics = metrics }
}

// NewReporter creates a new heartbeat reporter service.
func NewReporter(
	lggr logger.Logger,
	chainStatusManager protocol.ChainStatusManager,
	heartbeatClient heartbeatclient.HeartbeatSender,
	allSelectors []protocol.ChainSelector,
	verifierID string,
	interval time.Duration,
	opts ...ReporterOption,
) (*Reporter, error) {
	if lggr == nil {
		return nil, fmt.Errorf("logger cannot be nil")
	}
	if chainStatusManager == nil {
		return nil, fmt.Errorf("chainStatusManager cannot be nil")
	}
	if heartbeatClient == nil {
		return nil, fmt.Errorf("heartbeatClient cannot be nil")
	}
	if len(allSelectors) == 0 {
		return nil, fmt.Errorf("allSelectors cannot be empty")
	}
	if verifierID == "" {
		return nil, fmt.Errorf("verifierID cannot be empty")
	}

	if interval == 0 {
		interval = DefaultHeartbeatInterval
	}

	hr := &Reporter{
		stopCh:             make(chan struct{}),
		logger:             lggr,
		chainStatusManager: chainStatusManager,
		heartbeatClient:    heartbeatClient,
		allSelectors:       allSelectors,
		verifierID:         verifierID,
		interval:           interval,
	}
	for _, opt := range opts {
		opt(hr)
	}
	return hr, nil
}

// Start begins the heartbeat reporter service.
func (hr *Reporter) Start(ctx context.Context) error {
	return hr.StartOnce(hr.Name(), func() error {
		hr.logger.Infow("Starting heartbeat reporter", "interval", hr.interval)
		hr.wg.Add(1)
		go hr.reportLoop()
		return nil
	})
}

// Close stops the heartbeat reporter service.
func (hr *Reporter) Close() error {
	return hr.StopOnce(hr.Name(), func() error {
		hr.logger.Infow("Stopping heartbeat reporter")
		close(hr.stopCh)
		hr.wg.Wait()
		hr.logger.Infow("Heartbeat reporter stopped")
		return nil
	})
}

// Name returns the name of the service.
func (hr *Reporter) Name() string {
	return fmt.Sprintf("verifier.HeartbeatReporter[%s]", hr.verifierID)
}

// HealthReport returns a health report for the heartbeat reporter.
func (hr *Reporter) HealthReport() map[string]error {
	report := make(map[string]error)
	report[hr.Name()] = hr.Ready()
	return report
}

// reportLoop is the main loop that periodically sends heartbeats with chain statuses.
func (hr *Reporter) reportLoop() {
	defer hr.wg.Done()

	ctx, cancel := hr.stopCh.NewCtx()
	defer cancel()

	ticker := time.NewTicker(hr.interval)
	defer ticker.Stop()

	// Send initial heartbeat immediately.
	hr.sendHeartbeat(ctx)

	for {
		select {
		case <-ctx.Done():
			hr.logger.Infow("Heartbeat reporter loop stopped")
			return
		case <-ticker.C:
			hr.sendHeartbeat(ctx)
		}
	}
}

// sendHeartbeat reads chain statuses and sends them to the aggregator.
func (hr *Reporter) sendHeartbeat(ctx context.Context) {
	// Read chain statuses for all selectors.
	statusMap, err := hr.chainStatusManager.ReadChainStatuses(ctx, hr.allSelectors)
	if err != nil {
		hr.logger.Errorw("Failed to read chain statuses", "error", err)
		return
	}

	// Build block heights map for heartbeat.
	blockHeightsByChain := make(map[uint64]uint64)
	for _, selector := range hr.allSelectors {
		status, ok := statusMap[selector]
		if !ok {
			hr.logger.Debugw("Chain status not found", "chainSelector", selector)
			continue
		}

		// Add block height for this chain if available.
		// TODO: change to use latest seen block height instead of finalized when available.
		if status.FinalizedBlockHeight != nil {
			blockHeightsByChain[uint64(selector)] = status.FinalizedBlockHeight.Uint64()
		}
	}

	// Send heartbeat request.
	resp, err := hr.heartbeatClient.SendHeartbeat(ctx, blockHeightsByChain)
	if err != nil {
		hr.logger.Errorw("Failed to send heartbeat", "error", err)
		return
	}
	hr.recordSent(ctx, blockHeightsByChain)

	hr.logger.Debugw("Heartbeat sent successfully",
		"verifierId", hr.verifierID,
		"aggregatorId", resp.AggregatorID,
		"chainCount", len(blockHeightsByChain),
	)
	hr.logger.Debugw("Heartbeat details",
		"verifierId", hr.verifierID,
		"blockHeightsByChain", blockHeightsByChain,
		"chainBenchmarks", resp.ChainBenchmarks,
		"aggregatorId", resp.AggregatorID,
		"respTimestamp", resp.Timestamp,
	)
}

// recordSent records the heights at least one aggregator accepted, labeled like the source reader positions.
func (hr *Reporter) recordSent(ctx context.Context, blockHeightsByChain map[uint64]uint64) {
	if hr.metrics == nil {
		return
	}
	for selector, height := range blockHeightsByChain {
		sel := protocol.ChainSelector(selector)
		hr.metrics.With("verifier_id", hr.verifierID, "source_chain", sel.String(), "source_chain_name", sel.ChainName()).
			RecordSourceReaderBlock(ctx, monitoring.SourceReaderPositionFinalizedSent, height)
	}
}

var _ services.Service = (*Reporter)(nil)
