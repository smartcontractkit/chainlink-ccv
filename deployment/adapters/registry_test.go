package adapters

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	chainsel "github.com/smartcontractkit/chain-selectors"
	"github.com/smartcontractkit/chainlink-deployments-framework/datastore"
)

type stubAggregatorConfigAdapter struct {
	deployedChains []uint64
}

func (a stubAggregatorConfigAdapter) ResolveSourceVerifierAddress(datastore.DataStore, uint64, string) (string, error) {
	return "", nil
}

func (a stubAggregatorConfigAdapter) ResolveDestinationVerifierAddress(datastore.DataStore, uint64, string) (string, error) {
	return "", nil
}

func (a stubAggregatorConfigAdapter) GetDeployedChains(datastore.DataStore, string) []uint64 {
	return a.deployedChains
}

func TestAllDeployedCommitteeVerifierChainsDeduplicatesAndScopesByFamily(t *testing.T) {
	selA := chainsel.TEST_90000001.Selector
	selB := chainsel.TEST_90000002.Selector
	registry := newFamilyRegistry[AggregatorConfigAdapter]()
	registry.Register(chainsel.FamilyEVM, stubAggregatorConfigAdapter{deployedChains: []uint64{selB, selA, selB}})
	registry.Register(chainsel.FamilyCanton, stubAggregatorConfigAdapter{deployedChains: []uint64{selA}})

	got := allDeployedCommitteeVerifierChains(registry, nil, "default")
	want := []uint64{selA, selB}
	slices.Sort(want)
	require.Equal(t, want, got)
}
