package executor

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	coordinator "github.com/smartcontractkit/chainlink-ccv/executor"
	"github.com/smartcontractkit/chainlink-ccv/executor/pkg/monitoring"
	"github.com/smartcontractkit/chainlink-ccv/integration/pkg/cursechecker"
	"github.com/smartcontractkit/chainlink-ccv/internal/mocks"
	"github.com/smartcontractkit/chainlink-ccv/pkg/chainaccess"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-common/pkg/services"
)

// setupTestExecutor creates a test executor with the provided mocks.
func setupTestExecutor(
	t *testing.T,
	ct map[protocol.ChainSelector]*mocks.MockContractTransmitter,
	dr map[protocol.ChainSelector]*mocks.MockDestinationReader,
	vr *mocks.MockVerifierResultReader,
	address1, address2 protocol.UnknownAddress,
	sourceChainSelector protocol.ChainSelector,
) *ChainlinkExecutor {
	allContractTransmitters := make(map[protocol.ChainSelector]chainaccess.ContractTransmitter)
	for chain, mockCT := range ct {
		allContractTransmitters[chain] = mockCT
	}

	allDestinationReaders := make(map[protocol.ChainSelector]chainaccess.DestinationReader)
	allRMNReaders := make(map[protocol.ChainSelector]chainaccess.RMNCurseReader)
	for chain, mockDR := range dr {
		allDestinationReaders[chain] = mockDR
		allRMNReaders[chain] = mockDR
	}

	executorMonitoring := monitoring.NewNoopExecutorMonitoring()
	curseChecker := cursechecker.NewCachedCurseChecker(cursechecker.Params{
		Lggr:        logger.Test(t),
		Metrics:     executorMonitoring.Metrics(),
		RmnReaders:  allRMNReaders,
		CacheExpiry: 1 * time.Second,
	})

	defaultExecutorAddresses := map[protocol.ChainSelector]protocol.UnknownAddress{
		1: address1,
		2: address2,
	}
	defaultExecutorAddresses[sourceChainSelector] = address2

	return NewChainlinkExecutor(
		logger.Test(t),
		allContractTransmitters,
		allDestinationReaders,
		curseChecker,
		vr,
		mocks.NewMockLeaderElector(t),
		executorMonitoring,
		defaultExecutorAddresses,
	)
}

func Test_ChainlinkExecutor_Start_ClosesStartedReadersOnFailure(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
		1: mocks.NewMockContractTransmitter(t),
		2: mocks.NewMockContractTransmitter(t),
	}
	dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
		1: mocks.NewMockDestinationReader(t),
		2: mocks.NewMockDestinationReader(t),
	}
	vr := mocks.NewMockVerifierResultReader(t)
	executor := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)

	// Create mock services that implement services.Service for lifecycle testing
	successSvc := mocks.NewMockExecutor(t)
	successSvc.EXPECT().Start(mock.Anything).Return(nil).Once()
	successSvc.EXPECT().Close().Return(nil).Once()
	successSvc.EXPECT().Name().Return("success-reader").Maybe()

	failSvc := mocks.NewMockExecutor(t)
	failSvc.EXPECT().Start(mock.Anything).Return(errors.New("start failed")).Once()
	failSvc.EXPECT().Name().Return("fail-reader").Maybe()

	executor.readerServices = []services.Service{successSvc, failSvc}

	err = executor.Start(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "start failed")
}

func Test_ChainlinkExecutor_Ready_Degraded(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	newExecutor := func(t *testing.T, readerReady map[protocol.ChainSelector]bool) *ChainlinkExecutor {
		ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
			1: mocks.NewMockContractTransmitter(t),
			2: mocks.NewMockContractTransmitter(t),
		}
		dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{}
		for sel, ready := range readerReady {
			mockDR := mocks.NewMockDestinationReader(t)
			mockDR.EXPECT().IsReady(mock.Anything).Return(ready).Maybe()
			dr[sel] = mockDR
		}
		vr := mocks.NewMockVerifierResultReader(t)
		return setupTestExecutor(t, ct, dr, vr, address1, address2, 2)
	}

	t.Run("not started", func(t *testing.T) {
		e := newExecutor(t, map[protocol.ChainSelector]bool{1: true, 2: true})
		assert.Error(t, e.Ready())
	})

	t.Run("all readers ready", func(t *testing.T) {
		e := newExecutor(t, map[protocol.ChainSelector]bool{1: true, 2: true})
		require.NoError(t, e.Start(t.Context()))
		defer func() { assert.NoError(t, e.Close()) }()
		assert.NoError(t, e.Ready())
		assert.NoError(t, e.Degraded())
	})

	t.Run("one reader unready is degraded, not unready", func(t *testing.T) {
		e := newExecutor(t, map[protocol.ChainSelector]bool{1: true, 2: false})
		require.NoError(t, e.Start(t.Context()))
		defer func() { assert.NoError(t, e.Close()) }()
		assert.NoError(t, e.Ready())
		err := e.Degraded()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "DestinationReader[2]")
		assert.NotContains(t, err.Error(), "DestinationReader[1]")
	})

	t.Run("no reader ready is not ready", func(t *testing.T) {
		e := newExecutor(t, map[protocol.ChainSelector]bool{1: false, 2: false})
		require.NoError(t, e.Start(t.Context()))
		defer func() { assert.NoError(t, e.Close()) }()
		err := e.Ready()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no destination reader is ready across 2 chain(s)")
	})
}

func Test_ChainlinkExecutor_Validate(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	validExecutor := func(t *testing.T) *ChainlinkExecutor {
		ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
			1: mocks.NewMockContractTransmitter(t),
			2: mocks.NewMockContractTransmitter(t),
		}
		dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
			1: mocks.NewMockDestinationReader(t),
			2: mocks.NewMockDestinationReader(t),
		}
		vr := mocks.NewMockVerifierResultReader(t)
		return setupTestExecutor(t, ct, dr, vr, address1, address2, 2)
	}

	testcases := []struct {
		name            string
		modify          func(*ChainlinkExecutor)
		wantErrContains string
	}{
		{
			name:   "valid case - matching chains",
			modify: func(_ *ChainlinkExecutor) {},
		},
		{
			name: "mismatched supported chains should error",
			modify: func(e *ChainlinkExecutor) {
				e.contractTransmitters = map[protocol.ChainSelector]chainaccess.ContractTransmitter{
					1: mocks.NewMockContractTransmitter(t),
				}
			},
			wantErrContains: "must support the same chains",
		},
		{
			name:            "nil curse checker should error",
			modify:          func(e *ChainlinkExecutor) { e.curseChecker = nil },
			wantErrContains: "curse checker is required",
		},
		{
			name:            "nil verifier results reader should error",
			modify:          func(e *ChainlinkExecutor) { e.verifierResultsReader = nil },
			wantErrContains: "verifier results reader is required",
		},
		{
			name:            "nil monitoring should error",
			modify:          func(e *ChainlinkExecutor) { e.monitoring = nil },
			wantErrContains: "monitoring is required",
		},
		{
			name:            "nil default executor address map should error",
			modify:          func(e *ChainlinkExecutor) { e.defaultExecutorAddress = nil },
			wantErrContains: "default executor address map is required",
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ex := validExecutor(t)
			tc.modify(ex)

			err := ex.Validate()
			if tc.wantErrContains != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErrContains)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_ChainlinkExecutor_HandleMessage_CurseCheck(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	testcases := []struct {
		name          string
		isCursed      bool
		expectedRetry bool
		expectedError bool
	}{
		{
			name:          "cursed, should retry",
			isCursed:      true,
			expectedRetry: true,
			expectedError: false,
		},
		// we don't need to test the non cursed scenario, it will be covered in later tests
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
				1: mocks.NewMockContractTransmitter(t),
			}
			dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
				1: mocks.NewMockDestinationReader(t),
			}
			dr[1].EXPECT().CheckHealth(mock.Anything).Return(nil).Maybe()
			vr := mocks.NewMockVerifierResultReader(t)
			msg := generateFakeMessage(1, 2, 1, nil, address2)

			curseChecker := mocks.NewMockCurseChecker(t)
			curseChecker.EXPECT().IsRemoteChainCursed(mock.Anything, mock.Anything, mock.Anything).Return(tc.isCursed, nil).Once()
			executor := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)
			executor.curseChecker = curseChecker

			shouldRetry, err := executor.HandleMessage(context.Background(), msg)
			assert.Equal(t, tc.expectedRetry, shouldRetry)
			if tc.expectedError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_ChainlinkExecutor_HandleMessage_VerifierResults(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	testcases := []struct {
		name                 string
		verifierResults      []protocol.VerifierResult
		verifierResultsErr   error
		differentMessage     bool
		ccvInfo              protocol.CCVAddressInfo
		ccvInfoErr           error
		expectedRetry        bool
		expectedError        bool
		expectedNoResultsErr bool
		expectedReason       string
	}{
		{
			name: "valid verifier results - should continue",
			verifierResults: []protocol.VerifierResult{
				{MessageID: protocol.Bytes32{}, Message: generateFakeMessage(1, 2, 1, nil, address2), MessageCCVAddresses: []protocol.UnknownAddress{}, MessageExecutorAddress: address2},
			},
			ccvInfo:       protocol.CCVAddressInfo{},
			expectedRetry: false,
			expectedError: false,
		},
		{
			name:               "GetVerifierResults returns error - should retry",
			verifierResultsErr: errors.New("verifier results error"),
			expectedRetry:      true,
			expectedError:      true,
		},
		{
			name:                 "no verifier results - should retry with error",
			verifierResults:      []protocol.VerifierResult{},
			ccvInfo:              protocol.CCVAddressInfo{},
			expectedRetry:        true,
			expectedError:        true,
			expectedNoResultsErr: true,
			expectedReason:       monitoring.MessageTransitionReasonNoVerifierResults,
		},
		{
			name: "verifier results filtered out due to executor address mismatch - should retry with error",
			verifierResults: []protocol.VerifierResult{
				{MessageID: protocol.Bytes32{}, Message: generateFakeMessage(1, 2, 1, nil, address1), MessageCCVAddresses: []protocol.UnknownAddress{}, MessageExecutorAddress: address1}, // address1 doesn't match defaultExecutorAddress[2] = address2
			},
			ccvInfo:              protocol.CCVAddressInfo{},
			expectedRetry:        true,
			expectedError:        true,
			expectedNoResultsErr: true,
			expectedReason:       monitoring.MessageTransitionReasonNotDefaultExecutor,
		},
		{
			name: "verifier results filtered out due to message ID mismatch - should retry with error",
			verifierResults: []protocol.VerifierResult{
				{MessageID: protocol.Bytes32{}, Message: generateFakeMessage(1, 2, 1, nil, address2), MessageCCVAddresses: []protocol.UnknownAddress{}, MessageExecutorAddress: address2},
			},
			differentMessage:     true,
			ccvInfo:              protocol.CCVAddressInfo{},
			expectedRetry:        true,
			expectedError:        true,
			expectedNoResultsErr: true,
			expectedReason:       monitoring.MessageTransitionReasonNoVerifierResults,
		},
		{
			name: "mixed executor and message ID mismatches",
			verifierResults: []protocol.VerifierResult{
				{MessageExecutorAddress: address1},
				{MessageExecutorAddress: address2},
			},
			differentMessage:     true,
			expectedRetry:        true,
			expectedError:        true,
			expectedNoResultsErr: true,
			expectedReason:       monitoring.MessageTransitionReasonNoVerifierResults,
		},
		{
			name: "impossible receiver verifier quorum - should skip",
			verifierResults: []protocol.VerifierResult{
				{MessageID: protocol.Bytes32{}, Message: generateFakeMessage(1, 2, 1, nil, address2), MessageCCVAddresses: []protocol.UnknownAddress{}, MessageExecutorAddress: address2},
			},
			ccvInfo: protocol.CCVAddressInfo{
				OptionalCCVs:      []protocol.UnknownAddress{address1},
				OptionalThreshold: 1,
			},
			expectedRetry: false,
			expectedError: false,
		},
		{
			name: "permanent message rejection - should skip",
			verifierResults: []protocol.VerifierResult{
				{MessageID: protocol.Bytes32{}, Message: generateFakeMessage(1, 2, 1, nil, address2), MessageCCVAddresses: []protocol.UnknownAddress{}, MessageExecutorAddress: address2},
			},
			ccvInfoErr:    fmt.Errorf("failed to get Verifier Quorum for message: %w", chainaccess.ErrPermanentMessageRejection),
			expectedRetry: false,
			expectedError: true,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
				1: mocks.NewMockContractTransmitter(t),
			}

			dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
				1: mocks.NewMockDestinationReader(t),
			}
			dr[1].EXPECT().CheckHealth(mock.Anything).Return(nil).Maybe()
			dr[1].EXPECT().GetRMNCursedSubjects(mock.Anything).Return([]protocol.Bytes16{}, nil).Once()
			dr[1].EXPECT().GetMessageSuccess(mock.Anything, mock.Anything).Return(false, nil).Once()
			dr[1].EXPECT().IsReady(mock.Anything).Return(true).Maybe()
			dr[1].EXPECT().HasHonestAttempt(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(chainaccess.HonestAttemptCheck{}, nil).Maybe()
			dr[1].EXPECT().GetCCVSForMessage(mock.Anything, mock.Anything).Return(tc.ccvInfo, tc.ccvInfoErr).Maybe()

			vr := mocks.NewMockVerifierResultReader(t)
			msg := generateFakeMessage(1, 2, 1, nil, address2)
			messageID, _ := msg.MessageID()

			if tc.verifierResultsErr != nil {
				vr.EXPECT().GetVerifierResults(mock.Anything, mock.Anything).Return(nil, tc.verifierResultsErr).Once()
			} else {
				results := make([]protocol.VerifierResult, len(tc.verifierResults))
				for i, result := range tc.verifierResults {
					result.MessageID = messageID
					result.Message = msg
					if tc.differentMessage {
						result.Message = generateFakeMessage(1, 2, 2, nil, result.MessageExecutorAddress)
						result.MessageID = result.Message.MustMessageID()
						require.NotEqual(t, messageID, result.MessageID)
						require.NoError(t, result.ValidateFieldsConsistent())
					}
					results[i] = result
				}
				vr.EXPECT().GetVerifierResults(mock.Anything, mock.Anything).Return(results, nil).Maybe()
			}

			if !tc.expectedError && !tc.expectedNoResultsErr && len(tc.verifierResults) > 0 && tc.verifierResults[0].MessageExecutorAddress.Equal(address2) {
				ct[1].EXPECT().ConvertAndWriteMessageToChain(mock.Anything, mock.Anything).Return(nil).Maybe()
			}

			executor := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)

			shouldRetry, err := executor.HandleMessage(context.Background(), msg)
			assert.Equal(t, tc.expectedRetry, shouldRetry)
			if tc.expectedError {
				assert.Error(t, err)
				if tc.expectedNoResultsErr {
					assert.Contains(t, err.Error(), "no verifier results")
					assert.False(t, errors.Is(err, coordinator.ErrExecutionContended))
				}
			} else {
				assert.NoError(t, err)
			}
			if tc.differentMessage {
				ct[1].AssertNotCalled(t, "ConvertAndWriteMessageToChain", mock.Anything, mock.Anything)
			}
			if tc.expectedReason != "" {
				_, _, reason, err := executor.getVerifierResultsAndQuorum(context.Background(), msg, messageID)
				require.NoError(t, err)
				assert.Equal(t, tc.expectedReason, reason)
			}
		})
	}
}

func Test_ChainlinkExecutor_HandleMessage_OrderCCVData(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	testcases := []struct {
		name            string
		verifierResults []protocol.VerifierResult
		ccvInfo         protocol.CCVAddressInfo
		orderCCVDataErr bool
		expectedRetry   bool
		expectedError   bool
	}{
		{
			name: "orderCCVData succeeds - should continue",
			verifierResults: []protocol.VerifierResult{
				{MessageID: protocol.Bytes32{}, Message: generateFakeMessage(1, 2, 1, address1, address2), MessageCCVAddresses: []protocol.UnknownAddress{address1}, VerifierDestAddress: address1, CCVData: []byte("data1"), MessageExecutorAddress: address2},
			},
			ccvInfo: protocol.CCVAddressInfo{
				OptionalCCVs:      []protocol.UnknownAddress{address1},
				OptionalThreshold: 1,
			},
			expectedRetry: false,
			expectedError: false,
		},
		{
			name: "orderCCVData fails due to insufficient verifiers - should retry",
			verifierResults: []protocol.VerifierResult{
				{MessageID: protocol.Bytes32{}, Message: generateFakeMessage(1, 2, 1, address1, address2), MessageCCVAddresses: []protocol.UnknownAddress{address1}, VerifierDestAddress: address1, CCVData: []byte("data1"), MessageExecutorAddress: address2},
			},
			ccvInfo: protocol.CCVAddressInfo{
				RequiredCCVs:      []protocol.UnknownAddress{address2}, // address2 not in verifier results
				OptionalCCVs:      []protocol.UnknownAddress{address1},
				OptionalThreshold: 0,
			},
			orderCCVDataErr: true,
			expectedRetry:   true,
			expectedError:   true,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
				1: mocks.NewMockContractTransmitter(t),
			}

			dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
				1: mocks.NewMockDestinationReader(t),
			}
			dr[1].EXPECT().CheckHealth(mock.Anything).Return(nil).Maybe()
			dr[1].EXPECT().GetRMNCursedSubjects(mock.Anything).Return([]protocol.Bytes16{}, nil).Once()
			dr[1].EXPECT().GetMessageSuccess(mock.Anything, mock.Anything).Return(false, nil).Once()
			dr[1].EXPECT().IsReady(mock.Anything).Return(true).Maybe()
			dr[1].EXPECT().HasHonestAttempt(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(chainaccess.HonestAttemptCheck{}, nil).Maybe()
			dr[1].EXPECT().GetCCVSForMessage(mock.Anything, mock.Anything).Return(tc.ccvInfo, nil).Maybe()

			vr := mocks.NewMockVerifierResultReader(t)
			msg := generateFakeMessage(1, 2, 1, address1, address2)
			messageID, _ := msg.MessageID()

			results := make([]protocol.VerifierResult, len(tc.verifierResults))
			for i, result := range tc.verifierResults {
				result.MessageID = messageID
				result.Message = msg
				results[i] = result
			}
			vr.EXPECT().GetVerifierResults(mock.Anything, mock.Anything).Return(results, nil).Maybe()

			if !tc.orderCCVDataErr {
				ct[1].EXPECT().ConvertAndWriteMessageToChain(mock.Anything, mock.Anything).Return(nil).Once()
			}

			executor := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)

			shouldRetry, err := executor.HandleMessage(context.Background(), msg)
			assert.Equal(t, tc.expectedRetry, shouldRetry)
			if tc.expectedError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_ChainlinkExecutor_HandleMessage_ConvertAndWrite(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	testcases := []struct {
		name                       string
		convertAndWriteErr         error
		expectedRetry              bool
		expectedError              bool
		expectedExecutionContended bool
		expectedReportCheck        func(*testing.T, protocol.AbstractAggregatedReport) bool
	}{
		{
			name:               "ConvertAndWriteMessageToChain succeeds - should complete",
			convertAndWriteErr: nil,
			expectedRetry:      false,
			expectedError:      false,
		},
		{
			name:                       "ConvertAndWriteMessageToChain fails - should retry",
			convertAndWriteErr:         errors.New("convert and write failed"),
			expectedRetry:              true,
			expectedError:              true,
			expectedExecutionContended: true,
		},
		{
			name:               "ConvertAndWriteMessageToChain encoding error - should not retry",
			convertAndWriteErr: errors.Join(coordinator.ErrMessageEncoding, errors.New("unable to submit txn: invalid message encoding")),
			expectedRetry:      false,
			expectedError:      true,
		},
		{
			name:               "ConvertAndWriteMessageToChain terminal transmitter rejection - should not retry",
			convertAndWriteErr: errors.Join(coordinator.ErrMessageRejectedByTransmitter, errors.New("zero aggregated gas limits, message unexecutable")),
			expectedRetry:      false,
			expectedError:      true,
		},
		{
			name:               "ConvertAndWriteMessageToChain with correct report structure",
			convertAndWriteErr: nil,
			expectedRetry:      false,
			expectedError:      false,
			expectedReportCheck: func(t *testing.T, report protocol.AbstractAggregatedReport) bool {
				return len(report.CCVS) == 1 &&
					len(report.CCVData) == 1 &&
					string(report.CCVData[0]) == "data1"
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
				1: mocks.NewMockContractTransmitter(t),
			}

			dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
				1: mocks.NewMockDestinationReader(t),
			}
			dr[1].EXPECT().CheckHealth(mock.Anything).Return(nil).Maybe()
			dr[1].EXPECT().GetRMNCursedSubjects(mock.Anything).Return([]protocol.Bytes16{}, nil).Once()
			dr[1].EXPECT().GetMessageSuccess(mock.Anything, mock.Anything).Return(false, nil).Once()
			dr[1].EXPECT().IsReady(mock.Anything).Return(true).Once()
			dr[1].EXPECT().HasHonestAttempt(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(chainaccess.HonestAttemptCheck{}, nil).Once()
			dr[1].EXPECT().GetCCVSForMessage(mock.Anything, mock.Anything).Return(protocol.CCVAddressInfo{
				OptionalCCVs:      []protocol.UnknownAddress{address1},
				OptionalThreshold: 1,
			}, nil).Maybe()

			vr := mocks.NewMockVerifierResultReader(t)
			msg := generateFakeMessage(1, 2, 1, address1, address2)
			messageID, _ := msg.MessageID()

			vr.EXPECT().GetVerifierResults(mock.Anything, mock.Anything).Return([]protocol.VerifierResult{
				{MessageID: messageID, Message: msg, MessageCCVAddresses: []protocol.UnknownAddress{address1}, VerifierDestAddress: address1, CCVData: []byte("data1"), MessageExecutorAddress: address2},
			}, nil).Maybe()

			if tc.expectedReportCheck != nil {
				ct[1].EXPECT().ConvertAndWriteMessageToChain(mock.Anything, mock.MatchedBy(func(report protocol.AbstractAggregatedReport) bool {
					return tc.expectedReportCheck(t, report)
				})).Return(tc.convertAndWriteErr).Once()
			} else {
				ct[1].EXPECT().ConvertAndWriteMessageToChain(mock.Anything, mock.Anything).Return(tc.convertAndWriteErr).Once()
			}

			executor := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)

			shouldRetry, err := executor.HandleMessage(context.Background(), msg)
			assert.Equal(t, tc.expectedRetry, shouldRetry)
			if tc.expectedError {
				assert.Error(t, err)
				if tc.expectedExecutionContended {
					assert.True(t, errors.Is(err, coordinator.ErrExecutionContended))
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_orderCCVData(t *testing.T) {
	reqAddr1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	reqAddr2, err := protocol.RandomAddress()
	assert.NoError(t, err)
	optAddr1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	optAddr2, err := protocol.RandomAddress()
	assert.NoError(t, err)
	optAddr3, err := protocol.RandomAddress()
	assert.NoError(t, err)
	otherAddr, err := protocol.RandomAddress()
	assert.NoError(t, err)

	reqData1 := protocol.VerifierResult{VerifierDestAddress: reqAddr1, CCVData: []byte("req1"), Timestamp: time.UnixMilli(10)}
	reqData2 := protocol.VerifierResult{VerifierDestAddress: reqAddr2, CCVData: []byte("req2"), Timestamp: time.UnixMilli(20)}
	optData1 := protocol.VerifierResult{VerifierDestAddress: optAddr1, CCVData: []byte("opt1"), Timestamp: time.UnixMilli(5)}
	optData2 := protocol.VerifierResult{VerifierDestAddress: optAddr2, CCVData: []byte("opt2"), Timestamp: time.UnixMilli(25)}
	optData3 := protocol.VerifierResult{VerifierDestAddress: optAddr3, CCVData: []byte("opt3"), Timestamp: time.UnixMilli(15)}
	otherData := protocol.VerifierResult{VerifierDestAddress: otherAddr, CCVData: []byte("other"), Timestamp: time.UnixMilli(100)}

	testcases := []struct {
		name                string
		ccvDatas            []protocol.VerifierResult
		receiverCCVInfo     protocol.CCVAddressInfo
		expectedOrderedData [][]byte
		expectedOfframps    []protocol.UnknownAddress
		expectedTimestamp   int64
		expectedErr         error
		expectedErrContains string
	}{
		{
			name:     "happy path",
			ccvDatas: []protocol.VerifierResult{reqData1, reqData2, optData1, optData2, optData3, otherData},
			receiverCCVInfo: protocol.CCVAddressInfo{
				RequiredCCVs:      []protocol.UnknownAddress{reqAddr1, reqAddr2},
				OptionalCCVs:      []protocol.UnknownAddress{optAddr1, optAddr2, optAddr3},
				OptionalThreshold: 2,
			},
			expectedOrderedData: [][]byte{[]byte("req1"), []byte("req2"), []byte("opt1"), []byte("opt2")},
			expectedOfframps:    []protocol.UnknownAddress{reqAddr1, reqAddr2, optAddr1, optAddr2},
			expectedTimestamp:   25,
			expectedErr:         nil,
		},
		{
			name:     "missing required ccv",
			ccvDatas: []protocol.VerifierResult{reqData1, optData1, optData2, optData3},
			receiverCCVInfo: protocol.CCVAddressInfo{
				RequiredCCVs:      []protocol.UnknownAddress{reqAddr1, reqAddr2},
				OptionalCCVs:      []protocol.UnknownAddress{optAddr1, optAddr2, optAddr3},
				OptionalThreshold: 2,
			},
			expectedErr:         coordinator.ErrInsufficientVerifiers,
			expectedErrContains: "required CCV",
		},
		{
			name:     "insufficient optional ccvs",
			ccvDatas: []protocol.VerifierResult{reqData1, reqData2, optData1},
			receiverCCVInfo: protocol.CCVAddressInfo{
				RequiredCCVs:      []protocol.UnknownAddress{reqAddr1, reqAddr2},
				OptionalCCVs:      []protocol.UnknownAddress{optAddr1, optAddr2, optAddr3},
				OptionalThreshold: 2,
			},
			expectedErr:         coordinator.ErrInsufficientVerifiers,
			expectedErrContains: "not enough optional CCVs",
		},
		{
			name:     "optional threshold is 0",
			ccvDatas: []protocol.VerifierResult{reqData1, reqData2, optData1, optData2, optData3},
			receiverCCVInfo: protocol.CCVAddressInfo{
				RequiredCCVs:      []protocol.UnknownAddress{reqAddr1, reqAddr2},
				OptionalCCVs:      []protocol.UnknownAddress{optAddr1, optAddr2, optAddr3},
				OptionalThreshold: 0,
			},
			expectedOrderedData: [][]byte{[]byte("req1"), []byte("req2")},
			expectedOfframps:    []protocol.UnknownAddress{reqAddr1, reqAddr2},
			expectedTimestamp:   20,
			expectedErr:         nil,
		},
		{
			name:     "no required ccvs",
			ccvDatas: []protocol.VerifierResult{reqData1, reqData2, optData1, optData2, optData3},
			receiverCCVInfo: protocol.CCVAddressInfo{
				RequiredCCVs:      []protocol.UnknownAddress{},
				OptionalCCVs:      []protocol.UnknownAddress{optAddr1, optAddr2, optAddr3},
				OptionalThreshold: 2,
			},
			expectedOrderedData: [][]byte{[]byte("opt1"), []byte("opt2")},
			expectedOfframps:    []protocol.UnknownAddress{optAddr1, optAddr2},
			expectedTimestamp:   25,
			expectedErr:         nil,
		},
		{
			name:     "only takes up to threshold of optional ccvs",
			ccvDatas: []protocol.VerifierResult{reqData1, reqData2, optData1, optData2, optData3},
			receiverCCVInfo: protocol.CCVAddressInfo{
				RequiredCCVs:      []protocol.UnknownAddress{reqAddr1, reqAddr2},
				OptionalCCVs:      []protocol.UnknownAddress{optAddr1, optAddr2, optAddr3},
				OptionalThreshold: 2,
			},
			expectedOrderedData: [][]byte{[]byte("req1"), []byte("req2"), []byte("opt1"), []byte("opt2")},
			expectedOfframps:    []protocol.UnknownAddress{reqAddr1, reqAddr2, optAddr1, optAddr2},
			expectedTimestamp:   25, // max(20, max(5,25))
			expectedErr:         nil,
		},
		{
			name:     "correct timestamp calculation",
			ccvDatas: []protocol.VerifierResult{reqData1, reqData2, optData1, optData2, optData3},
			receiverCCVInfo: protocol.CCVAddressInfo{
				RequiredCCVs:      []protocol.UnknownAddress{reqAddr1, reqAddr2},           // timestamps 10, 20. max is 20
				OptionalCCVs:      []protocol.UnknownAddress{optAddr1, optAddr3, optAddr2}, // timestamps 5, 15, 25
				OptionalThreshold: 2,
			},
			// first two optional ccvs found are optAddr1 (ts 5) and optAddr3 (ts 15)
			// optional timestamps are [5, 15]. sorted [5, 15]. minSignificant is 15.
			// latest is max(20, 15) = 20
			expectedOrderedData: [][]byte{[]byte("req1"), []byte("req2"), []byte("opt1"), []byte("opt3")},
			expectedOfframps:    []protocol.UnknownAddress{reqAddr1, reqAddr2, optAddr1, optAddr3},
			expectedTimestamp:   20,
			expectedErr:         nil,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			orderedData, orderedOfframps, timestamp, err := orderCCVData(tc.ccvDatas, tc.receiverCCVInfo)

			if tc.expectedErr != nil {
				assert.Error(t, err)
				assert.True(t, errors.Is(err, tc.expectedErr))
				if tc.expectedErrContains != "" {
					assert.Contains(t, err.Error(), tc.expectedErrContains)
				}
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expectedOrderedData, orderedData)
				assert.Equal(t, tc.expectedOfframps, orderedOfframps)
				assert.Equal(t, tc.expectedTimestamp, timestamp)
			}
		})
	}
}

func Test_ChainlinkExecutor_HandleMessage_PollerNotReady(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	t.Run("poller not ready - should retry without error", func(t *testing.T) {
		ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
			1: mocks.NewMockContractTransmitter(t),
		}
		dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
			1: mocks.NewMockDestinationReader(t),
		}
		dr[1].EXPECT().CheckHealth(mock.Anything).Return(nil).Maybe()
		dr[1].EXPECT().GetRMNCursedSubjects(mock.Anything).Return([]protocol.Bytes16{}, nil).Once()
		dr[1].EXPECT().GetMessageSuccess(mock.Anything, mock.Anything).Return(false, nil).Once()
		dr[1].EXPECT().GetCCVSForMessage(mock.Anything, mock.Anything).Return(protocol.CCVAddressInfo{}, nil).Maybe()
		dr[1].EXPECT().IsReady(protocol.ChainSelector(1)).Return(false).Once()

		vr := mocks.NewMockVerifierResultReader(t)
		msg := generateFakeMessage(1, 2, 1, nil, address2)
		messageID, _ := msg.MessageID()
		vr.EXPECT().GetVerifierResults(mock.Anything, mock.Anything).Return([]protocol.VerifierResult{
			{MessageID: messageID, Message: msg, MessageCCVAddresses: []protocol.UnknownAddress{}, MessageExecutorAddress: address2},
		}, nil).Maybe()

		ex := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)

		shouldRetry, err := ex.HandleMessage(context.Background(), msg)
		assert.True(t, shouldRetry, "should indicate retry when poller is not ready")
		assert.NoError(t, err, "should not return error when poller is not ready")
	})

	t.Run("poller ready - should proceed to honest attempt check", func(t *testing.T) {
		ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
			1: mocks.NewMockContractTransmitter(t),
		}
		dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
			1: mocks.NewMockDestinationReader(t),
		}
		dr[1].EXPECT().CheckHealth(mock.Anything).Return(nil).Maybe()
		dr[1].EXPECT().GetRMNCursedSubjects(mock.Anything).Return([]protocol.Bytes16{}, nil).Once()
		dr[1].EXPECT().GetMessageSuccess(mock.Anything, mock.Anything).Return(false, nil).Once()
		dr[1].EXPECT().GetCCVSForMessage(mock.Anything, mock.Anything).Return(protocol.CCVAddressInfo{}, nil).Maybe()
		dr[1].EXPECT().IsReady(protocol.ChainSelector(1)).Return(true).Once()
		dr[1].EXPECT().HasHonestAttempt(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(chainaccess.HonestAttemptCheck{}, nil).Once()

		ct[1].EXPECT().ConvertAndWriteMessageToChain(mock.Anything, mock.Anything).Return(nil).Once()

		vr := mocks.NewMockVerifierResultReader(t)
		msg := generateFakeMessage(1, 2, 1, nil, address2)
		messageID, _ := msg.MessageID()
		vr.EXPECT().GetVerifierResults(mock.Anything, mock.Anything).Return([]protocol.VerifierResult{
			{MessageID: messageID, Message: msg, MessageCCVAddresses: []protocol.UnknownAddress{}, MessageExecutorAddress: address2},
		}, nil).Maybe()

		ex := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)

		shouldRetry, err := ex.HandleMessage(context.Background(), msg)
		assert.False(t, shouldRetry, "should not retry when poller is ready and execution succeeds")
		assert.NoError(t, err)
	})
}

func Test_ChainlinkExecutor_CheckValidMessage_HealthCheck(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	testcases := []struct {
		name          string
		healthErr     error
		expectedError bool
	}{
		{
			name:          "healthy reader - valid message",
			healthErr:     nil,
			expectedError: false,
		},
		{
			name:          "critically failed reader - rejects message",
			healthErr:     errors.New("failed to get start block: rpc timeout"),
			expectedError: true,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
				1: mocks.NewMockContractTransmitter(t),
			}
			dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
				1: mocks.NewMockDestinationReader(t),
			}
			dr[1].EXPECT().CheckHealth(protocol.ChainSelector(1)).Return(tc.healthErr).Once()

			vr := mocks.NewMockVerifierResultReader(t)
			executor := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)
			msg := generateFakeMessage(1, 2, 1, nil, address2)

			err := executor.CheckValidMessage(context.Background(), msg)
			if tc.expectedError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "critically failed")
				assert.True(t, errors.Is(err, coordinator.ErrDestinationReaderUnhealthy))
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func Test_ChainlinkExecutor_HandleMessage_DestinationReaderUnhealthy(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	t.Run("reader health failure is retryable", func(t *testing.T) {
		ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
			1: mocks.NewMockContractTransmitter(t),
		}
		dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
			1: mocks.NewMockDestinationReader(t),
		}
		dr[1].EXPECT().CheckHealth(mock.Anything).Return(errors.New("rpc unreachable")).Once()
		vr := mocks.NewMockVerifierResultReader(t)
		executor := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)
		msg := generateFakeMessage(1, 2, 1, nil, address2)

		shouldRetry, err := executor.HandleMessage(context.Background(), msg)
		assert.True(t, shouldRetry)
		assert.Error(t, err)
		assert.True(t, errors.Is(err, coordinator.ErrDestinationReaderUnhealthy))
	})

	t.Run("missing reader is not retryable", func(t *testing.T) {
		ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{
			1: mocks.NewMockContractTransmitter(t),
		}
		dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{
			1: mocks.NewMockDestinationReader(t),
		}
		vr := mocks.NewMockVerifierResultReader(t)
		executor := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)
		msg := generateFakeMessage(99, 2, 1, nil, address2)

		shouldRetry, err := executor.HandleMessage(context.Background(), msg)
		assert.False(t, shouldRetry)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "no destination reader for chain")
		assert.False(t, errors.Is(err, coordinator.ErrDestinationReaderUnhealthy))
	})
}

// generateFakeMessage creates a fake protocol.Message for testing purposes.
// It accepts destChainSelector, sourceChainSelector, and sequenceNumber as parameters.
// If verifierAddress is nil, an empty slice is used for CCV addresses.
func generateFakeMessage(destChainSelector, sourceChainSelector protocol.ChainSelector, sequenceNumber protocol.SequenceNumber, verifierAddress, executorAddress protocol.UnknownAddress) protocol.Message {
	// Use zero addresses and empty byte slices for simplicity
	var (
		emptyAddress protocol.UnknownAddress
		emptyBytes   []byte
	)
	var ccvAddresses []protocol.UnknownAddress
	if len(verifierAddress) > 0 {
		ccvAddresses = []protocol.UnknownAddress{verifierAddress}
	} else {
		ccvAddresses = []protocol.UnknownAddress{}
	}
	ccvAndExecutorHash, _ := protocol.ComputeCCVAndExecutorHash(ccvAddresses, executorAddress)
	return protocol.Message{
		Sender:               emptyAddress,
		Data:                 emptyBytes,
		OnRampAddress:        emptyAddress,
		TokenTransfer:        nil,
		OffRampAddress:       emptyAddress,
		DestBlob:             emptyBytes,
		Receiver:             emptyAddress,
		SourceChainSelector:  sourceChainSelector,
		DestChainSelector:    destChainSelector,
		SequenceNumber:       sequenceNumber,
		ExecutionGasLimit:    0,
		CcipReceiveGasLimit:  0,
		Finality:             0,
		CcvAndExecutorHash:   ccvAndExecutorHash,
		DestBlobLength:       0,
		TokenTransferLength:  0,
		DataLength:           0,
		ReceiverLength:       0,
		SenderLength:         0,
		Version:              1,
		OffRampAddressLength: 0,
		OnRampAddressLength:  0,
	}
}

func Test_ChainlinkExecutor_HandleMessage_AttemptThatIsNotHonest(t *testing.T) {
	address1, err := protocol.RandomAddress()
	assert.NoError(t, err)
	address2, err := protocol.RandomAddress()
	assert.NoError(t, err)

	notHonest := chainaccess.HonestAttemptCheck{NotHonestAttemptExists: true}

	tests := []struct {
		name            string
		check           chainaccess.HonestAttemptCheck
		firstRanked     *bool
		electorErr      error
		wantTransmit    bool
		wantShouldRetry bool
		wantErr         bool
	}{
		{name: "no attempt: the executor sends without the elector", check: chainaccess.HonestAttemptCheck{}, wantTransmit: true},
		{name: "honest attempt: the executor rechecks without the elector", check: chainaccess.HonestAttemptCheck{Honest: true}, wantShouldRetry: true},
		{name: "failed honest attempt: the executor stops without the elector", check: chainaccess.HonestAttemptCheck{Honest: true, HonestAttemptFailed: true}},
		{name: "attempt not honest, executor is first ranked: sends", check: notHonest, firstRanked: new(true), wantTransmit: true},
		{name: "attempt not honest, executor is not first ranked: skips", check: notHonest, firstRanked: new(false)},
		{name: "attempt not honest, elector fails: retries later", check: notHonest, electorErr: errors.New("elector"), wantShouldRetry: true, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ct := map[protocol.ChainSelector]*mocks.MockContractTransmitter{1: mocks.NewMockContractTransmitter(t)}
			dr := map[protocol.ChainSelector]*mocks.MockDestinationReader{1: mocks.NewMockDestinationReader(t)}
			dr[1].EXPECT().CheckHealth(mock.Anything).Return(nil).Maybe()
			dr[1].EXPECT().GetRMNCursedSubjects(mock.Anything).Return([]protocol.Bytes16{}, nil).Once()
			dr[1].EXPECT().GetMessageSuccess(mock.Anything, mock.Anything).Return(false, nil).Once()
			dr[1].EXPECT().GetCCVSForMessage(mock.Anything, mock.Anything).Return(protocol.CCVAddressInfo{}, nil).Maybe()
			dr[1].EXPECT().IsReady(protocol.ChainSelector(1)).Return(true).Once()
			dr[1].EXPECT().HasHonestAttempt(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(tc.check, nil).Once()
			if tc.wantTransmit {
				ct[1].EXPECT().ConvertAndWriteMessageToChain(mock.Anything, mock.Anything).Return(nil).Once()
			}

			vr := mocks.NewMockVerifierResultReader(t)
			msg := generateFakeMessage(1, 2, 1, nil, address2)
			messageID, _ := msg.MessageID()
			vr.EXPECT().GetVerifierResults(mock.Anything, mock.Anything).Return([]protocol.VerifierResult{
				{MessageID: messageID, Message: msg, MessageCCVAddresses: []protocol.UnknownAddress{}, MessageExecutorAddress: address2},
			}, nil).Maybe()

			ex := setupTestExecutor(t, ct, dr, vr, address1, address2, 2)
			if tc.firstRanked != nil || tc.electorErr != nil {
				result := tc.firstRanked != nil && *tc.firstRanked
				ex.leaderElector.(*mocks.MockLeaderElector).EXPECT().
					IsFirstRanked(messageID, protocol.ChainSelector(1)).
					Return(result, tc.electorErr).Once()
			}

			shouldRetry, err := ex.HandleMessage(context.Background(), msg)
			assert.Equal(t, tc.wantShouldRetry, shouldRetry)
			if tc.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}
