package heartbeat_test

import (
	"context"
	"errors"
	"math/big"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-ccv/integration/pkg/heartbeatclient"
	"github.com/smartcontractkit/chainlink-ccv/internal/mocks"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/heartbeat"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/monitoring"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
)

func startMetricsReporter(t *testing.T, sendErr error) (*monitoring.FakeVerifierMetricLabeler, *atomic.Int32) {
	t.Helper()
	selectors := []protocol.ChainSelector{1}
	statusMgr := mocks.NewMockChainStatusManager(t)
	statusMgr.On("ReadChainStatuses", mock.Anything, selectors).Return(map[protocol.ChainSelector]*protocol.ChainStatusInfo{
		1: {ChainSelector: 1, FinalizedBlockHeight: big.NewInt(100)},
	}, nil)

	sends := &atomic.Int32{}
	client := new(mockHeartbeatClient)
	client.On("SendHeartbeat", mock.Anything, map[uint64]uint64{1: 100}).
		Run(func(mock.Arguments) { sends.Add(1) }).
		Return(heartbeatclient.HeartbeatResponse{}, sendErr)

	fake := monitoring.NewFakeVerifierMonitoring().Fake
	reporter, err := heartbeat.NewReporter(logger.Test(t), statusMgr, client, selectors, "test-verifier",
		20*time.Millisecond, heartbeat.WithMetrics(fake))
	require.NoError(t, err)
	require.NoError(t, reporter.Start(context.Background()))
	t.Cleanup(func() { require.NoError(t, reporter.Close()) })
	return fake, sends
}

func TestHeartbeatReporter_RecordsSentPositionOnSuccess(t *testing.T) {
	fake, _ := startMetricsReporter(t, nil)
	require.Eventually(t, func() bool {
		got, ok := fake.ReaderBlock(monitoring.SourceReaderPositionFinalizedSent)
		return ok && got == 100
	}, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, []string{"verifier_id", "test-verifier", "source_chain", "1", "source_chain_name", protocol.ChainSelector(1).ChainName()}, fake.Labels())
}

func TestHeartbeatReporter_DoesNotRecordSentPositionOnFailure(t *testing.T) {
	fake, sends := startMetricsReporter(t, errors.New("all aggregators failed"))
	require.Eventually(t, func() bool { return sends.Load() >= 2 }, 10*time.Second, 10*time.Millisecond)
	_, ok := fake.ReaderBlock(monitoring.SourceReaderPositionFinalizedSent)
	require.False(t, ok, "a failed heartbeat must not be recorded as sent")
}
