package sourcereader

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-ccv/internal/mocks"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/monitoring"
)

func fakeMetrics(t *testing.T, srs *Service) *monitoring.FakeVerifierMetricLabeler {
	t.Helper()
	fake, ok := srs.monitoring.(*monitoring.FakeVerifierMonitoring)
	require.True(t, ok)
	return fake.Fake
}

func requireReaderBlock(t *testing.T, fake *monitoring.FakeVerifierMetricLabeler, position string, want uint64) {
	t.Helper()
	got, ok := fake.ReaderBlock(position)
	require.True(t, ok, "position %s was not recorded", position)
	require.Equal(t, want, got, "position %s", position)
}

// A held checkpoint leaves finalized_checkpoint behind finalized_processed until the task settles.
func TestSRS_BlockPositions_CheckpointHeldThenAdvances(t *testing.T) {
	state := &scanCheckpointState{height: 89}
	reader := mocks.NewMockSourceReader(t)
	srs, queue := newScanCheckpointService(t, reader, state, 5000)
	fake := fakeMetrics(t, srs)
	events := createTestMessageSentEvents(t, 1, protocol.ChainSelector(1337), defaultDestChain, []uint64{100})
	events[0].BlockHash = hashOf(0x64)

	// The header lookup fails, so the ready task is unconfirmed and the checkpoint is held.
	reader.EXPECT().FetchMessageSentEvents(mock.Anything, uint64(90), uint64(0)).Return(events, nil).Once()
	reader.EXPECT().GetBlocksHeaders(mock.Anything, []uint64{100}).Return(nil, assert.AnError).Once()
	runPollCycle(t.Context(), srs, 110, 100)
	require.Empty(t, state.writes)
	requireReaderBlock(t, fake, monitoring.SourceReaderPositionLatestScanned, 110)
	requireReaderBlock(t, fake, monitoring.SourceReaderPositionFinalizedProcessed, 100)
	_, ok := fake.ReaderBlock(monitoring.SourceReaderPositionFinalizedCheckpoint)
	require.False(t, ok, "a held checkpoint must not be recorded")

	// The task confirms and publishes, so the checkpoint catches up with the processed block.
	reader.EXPECT().FetchMessageSentEvents(mock.Anything, uint64(100), uint64(0)).Return(events, nil).Once()
	reader.EXPECT().GetBlocksHeaders(mock.Anything, []uint64{100}).
		Return(map[uint64]protocol.BlockHeader{100: {Number: 100, Hash: protocol.Bytes32{0x64}}}, nil).Once()
	runPollCycle(t.Context(), srs, 115, 105)
	require.Len(t, queue.Published(), 1)
	require.Equal(t, []uint64{105}, state.writes)
	requireReaderBlock(t, fake, monitoring.SourceReaderPositionLatestScanned, 115)
	requireReaderBlock(t, fake, monitoring.SourceReaderPositionFinalizedProcessed, 105)
	requireReaderBlock(t, fake, monitoring.SourceReaderPositionFinalizedCheckpoint, 105)
}

// A changed block hash rewinds both scan positions to the block before the task.
func TestSRS_BlockPositions_RewindLowersPositions(t *testing.T) {
	state := &scanCheckpointState{height: 89}
	reader := mocks.NewMockSourceReader(t)
	srs, queue := newScanCheckpointService(t, reader, state, 5000)
	fake := fakeMetrics(t, srs)
	events := createTestMessageSentEvents(t, 1, protocol.ChainSelector(1337), defaultDestChain, []uint64{100})
	events[0].BlockHash = hashOf(0x64)

	reader.EXPECT().FetchMessageSentEvents(mock.Anything, uint64(90), uint64(0)).Return(events, nil).Once()
	reader.EXPECT().GetBlocksHeaders(mock.Anything, []uint64{100}).
		Return(map[uint64]protocol.BlockHeader{100: {Number: 100, Hash: protocol.Bytes32{0x65}}}, nil).Once()
	runPollCycle(t.Context(), srs, 110, 100)
	require.Empty(t, queue.Published())
	require.Empty(t, state.writes)
	requireReaderBlock(t, fake, monitoring.SourceReaderPositionLatestScanned, 99)
	requireReaderBlock(t, fake, monitoring.SourceReaderPositionFinalizedProcessed, 99)
}

// A scan that makes no progress records coverage up to the block before the scan start.
func TestSRS_BlockPositions_FailedScanRecordsCoverage(t *testing.T) {
	state := &scanCheckpointState{height: 89}
	reader := mocks.NewMockSourceReader(t)
	srs, _ := newScanCheckpointService(t, reader, state, 5000)
	fake := fakeMetrics(t, srs)

	reader.EXPECT().FetchMessageSentEvents(mock.Anything, uint64(90), uint64(0)).Return(nil, assert.AnError).Once()
	srs.processEventCycle(t.Context(), &protocol.BlockHeader{Number: 110}, &protocol.BlockHeader{Number: 100})
	requireReaderBlock(t, fake, monitoring.SourceReaderPositionLatestScanned, 89)
	_, ok := fake.ReaderBlock(monitoring.SourceReaderPositionFinalizedProcessed)
	require.False(t, ok, "a scan without progress must not move the processed block")
}
