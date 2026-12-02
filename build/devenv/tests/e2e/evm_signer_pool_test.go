package e2e

import (
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	cldfevm "github.com/smartcontractkit/chainlink-deployments-framework/chain/evm"
	"github.com/stretchr/testify/require"
)

type fakeWETH struct {
	balances    map[common.Address]*big.Int
	withdraw    []common.Address
	withdrawErr error
	depositCtx  []context.Context
	approveCtx  []context.Context
	withdrawCtx []context.Context
}

func (f *fakeWETH) BalanceOf(_ *bind.CallOpts, owner common.Address) (*big.Int, error) {
	if bal, ok := f.balances[owner]; ok {
		return bal, nil
	}
	return big.NewInt(0), nil
}

func (f *fakeWETH) Deposit(opts *bind.TransactOpts) (*types.Transaction, error) {
	f.depositCtx = append(f.depositCtx, opts.Context)
	return types.NewTx(&types.LegacyTx{}), nil
}

func (f *fakeWETH) Approve(opts *bind.TransactOpts, _ common.Address, _ *big.Int) (*types.Transaction, error) {
	f.approveCtx = append(f.approveCtx, opts.Context)
	return types.NewTx(&types.LegacyTx{}), nil
}

func (f *fakeWETH) Withdraw(opts *bind.TransactOpts, _ *big.Int) (*types.Transaction, error) {
	if f.withdrawErr != nil {
		return nil, f.withdrawErr
	}
	f.withdraw = append(f.withdraw, opts.From)
	f.withdrawCtx = append(f.withdrawCtx, opts.Context)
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

func TestEnsureWalletWETHPassesCtxToTxs(t *testing.T) {
	// Regression: pool transactors ignore the caller's ctx; deposit and approve must carry it.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fakeWETH{balances: map[common.Address]*big.Int{{1}: big.NewInt(0)}} // below required: deposit path
	chain := cldfevm.Chain{Confirm: func(*types.Transaction) (uint64, error) { return 1, nil }}

	require.NoError(t, ensureWalletWETH(ctx, chain, f, addr(1), common.Address{9}))
	require.Equal(t, []context.Context{ctx}, f.depositCtx)
	require.Equal(t, []context.Context{ctx}, f.approveCtx)
}

func TestReleaseWETHPassesCtxToWithdraw(t *testing.T) {
	// Regression: a stalled withdraw RPC must honor the caller's deadline.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fakeWETH{balances: map[common.Address]*big.Int{{1}: big.NewInt(1e18)}}
	pool := &evmSignerPool{
		users:   []*bind.TransactOpts{addr(1)},
		weth:    f,
		confirm: func(*types.Transaction) (uint64, error) { return 1, nil },
	}

	require.NoError(t, pool.releaseWETH(ctx, nil))
	require.Equal(t, []context.Context{ctx}, f.withdrawCtx)
}
