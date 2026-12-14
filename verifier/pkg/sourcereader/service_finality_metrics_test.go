package sourcereader

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-ccv/common"
	"github.com/smartcontractkit/chainlink-ccv/internal/mocks"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	verifiermonitoring "github.com/smartcontractkit/chainlink-ccv/verifier/pkg/monitoring"
	verifier "github.com/smartcontractkit/chainlink-ccv/verifier/pkg/vtypes"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
)

// seriesCall is one SetVerifierFinalityViolated write and the label set it was made with.
type seriesCall struct {
	labels   string
	violated bool
}

// seriesShared is the recording store shared by every labeler derived from one base.
type seriesShared struct {
	mu    sync.Mutex
	calls []seriesCall
}

// seriesLabeler records the attribute set behind each gauge write, the way an OTel backend
// separates series: writes through different attribute sets are different series.
type seriesLabeler struct {
	*verifiermonitoring.FakeVerifierMetricLabeler
	shared *seriesShared
	labels string
}

func newSeriesLabeler() *seriesLabeler {
	return &seriesLabeler{
		FakeVerifierMetricLabeler: &verifiermonitoring.FakeVerifierMetricLabeler{},
		shared:                    &seriesShared{},
	}
}

func (l *seriesLabeler) With(keyValues ...string) verifier.MetricLabeler {
	pairs := make([]string, 0, len(keyValues)/2)
	for i := 0; i+1 < len(keyValues); i += 2 {
		pairs = append(pairs, keyValues[i]+"="+keyValues[i+1])
	}
	return &seriesLabeler{
		FakeVerifierMetricLabeler: l.FakeVerifierMetricLabeler,
		shared:                    l.shared,
		labels:                    strings.Join(pairs, ","),
	}
}

func (l *seriesLabeler) SetVerifierFinalityViolated(_ context.Context, _ protocol.ChainSelector, violated bool) {
	l.shared.mu.Lock()
	defer l.shared.mu.Unlock()
	l.shared.calls = append(l.shared.calls, seriesCall{labels: l.labels, violated: violated})
}

// seriesMonitoring serves a seriesLabeler as the verifier's metrics.
type seriesMonitoring struct {
	*verifiermonitoring.FakeVerifierMonitoring
	labeler *seriesLabeler
}

func (m seriesMonitoring) Metrics() verifier.MetricLabeler { return m.labeler }

// The finality checker sets verifier_source_chain_finality_violated and the recovery reset clears
// it. They must write the same series, or the gauge stays at 1 after a successful reset.
func TestFinalityViolationGaugeDetectAndClearShareOneSeries(t *testing.T) {
	ctx := t.Context()
	labeler := newSeriesLabeler()
	monitoring := seriesMonitoring{
		FakeVerifierMonitoring: verifiermonitoring.NewFakeVerifierMonitoring(),
		labeler:                labeler,
	}

	srs, err := NewService(
		"verifier-7",
		mocks.NewMockSourceReader(t),
		protocol.ChainSelector(1337),
		mocks.NewMockChainStatusManager(t),
		logger.Test(t),
		verifier.SourceConfig{},
		mocks.NewMockCurseCheckerService(t),
		&noopFilter{},
		monitoring,
		&fakeTaskQueue{},
		common.AllowAllMessagesChecker{},
	)
	require.NoError(t, err)

	checker, ok := srs.finalityChecker.(*FinalityViolationCheckerService)
	require.True(t, ok, "the default source config uses the header checker")

	// Detection writes through the checker's labeler; the reset clears through the service's.
	checker.metrics.SetVerifierFinalityViolated(ctx, srs.chainSelector, true)
	srs.metrics().SetVerifierFinalityViolated(ctx, srs.chainSelector, false)

	labeler.shared.mu.Lock()
	calls := append([]seriesCall(nil), labeler.shared.calls...)
	labeler.shared.mu.Unlock()

	require.Len(t, calls, 2)
	require.True(t, calls[0].violated)
	require.False(t, calls[1].violated)
	require.Equal(t, calls[0].labels, calls[1].labels,
		"detection and clear must write the same series, or the violation never clears")
	require.Contains(t, calls[0].labels, "verifier_id=verifier-7")
	require.Contains(t, calls[0].labels, "source_chain=1337")
}
