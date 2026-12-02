package e2e

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/stretchr/testify/require"
)

type fakeWETH struct {
	balances    map[common.Address]*big.Int
	withdraw    []common.Address
	withdrawErr error
}

func (f *fakeWETH) BalanceOf(_ *bind.CallOpts, owner common.Address) (*big.Int, error) {
	if bal, ok := f.balances[owner]; ok {
		return bal, nil
	}
	return big.NewInt(0), nil
}

func (f *fakeWETH) Withdraw(opts *bind.TransactOpts, _ *big.Int) (*types.Transaction, error) {
	if f.withdrawErr != nil {
		return nil, f.withdrawErr
	}
	f.withdraw = append(f.withdraw, opts.From)
	return types.NewTx(&types.LegacyTx{}), nil
}

func addr(i byte) *bind.TransactOpts { return &bind.TransactOpts{From: common.Address{i}} }

func TestReleaseWETHUnwrapsAllBalances(t *testing.T) {
	f := &fakeWETH{balances: map[common.Address]*big.Int{
		{1}: big.NewInt(1e18),
		{2}: big.NewInt(5e17),
	}}
	confirms := 0
	pool := &evmSignerPool{
		users:   []*bind.TransactOpts{addr(1), addr(2), addr(3)},
		weth:    f,
		confirm: func(*types.Transaction) (uint64, error) { confirms++; return 1, nil },
	}
	require.NoError(t, pool.releaseWETH(context.Background(), nil))
	require.Equal(t, []common.Address{{1}, {2}}, f.withdraw)
	require.Equal(t, 2, confirms)
}

func TestReleaseWETHSkipsZeroBalance(t *testing.T) {
	f := &fakeWETH{balances: map[common.Address]*big.Int{{1}: big.NewInt(0)}}
	confirms := 0
	pool := &evmSignerPool{
		users:   []*bind.TransactOpts{addr(1)},
		weth:    f,
		confirm: func(*types.Transaction) (uint64, error) { confirms++; return 1, nil },
	}
	require.NoError(t, pool.releaseWETH(context.Background(), nil))
	require.Empty(t, f.withdraw)
	require.Zero(t, confirms)
}

func TestReleaseWETHErrorsPropagate(t *testing.T) {
	wdErr := errors.New("withdraw")
	pool := &evmSignerPool{
		users: []*bind.TransactOpts{addr(1)},
		weth:  &fakeWETH{balances: map[common.Address]*big.Int{{1}: big.NewInt(1)}, withdrawErr: wdErr},
	}
	require.ErrorIs(t, pool.releaseWETH(context.Background(), nil), wdErr)
}

func TestReleaseWETHSkipsBusyWallet(t *testing.T) {
	// Regression: unwrapping a wallet with an unsettled tx would revert that tx's fee payment.
	f := &fakeWETH{balances: map[common.Address]*big.Int{
		{1}: big.NewInt(1),
		{2}: big.NewInt(1),
	}}
	pool := &evmSignerPool{
		users:   []*bind.TransactOpts{addr(1), addr(2)},
		weth:    f,
		confirm: func(*types.Transaction) (uint64, error) { return 1, nil },
	}
	busy := map[common.Address]struct{}{{1}: {}}

	require.NoError(t, pool.releaseWETH(context.Background(), busy))
	require.Equal(t, []common.Address{{2}}, f.withdraw)
}
