package e2e

import (
	"context"
	"fmt"
	"math/big"
	"sync/atomic"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/params"

	cldfevm "github.com/smartcontractkit/chainlink-deployments-framework/chain/evm"
	"github.com/smartcontractkit/chainlink-evm/gethwrappers/shared/generated/initial/weth9"

	ccv "github.com/smartcontractkit/chainlink-ccv/build/devenv"
)

const (
	// minWalletETH is the per-wallet native floor: gas plus the WETH fee deposit.
	minWalletETH = 2
)

var poolLog = ccv.Plog.With().Str("component", "evm-signer-pool").Logger()

// wethOps is the WETH surface the pool needs.
type wethOps interface {
	BalanceOf(opts *bind.CallOpts, owner common.Address) (*big.Int, error)
	Deposit(opts *bind.TransactOpts) (*types.Transaction, error)
	Approve(opts *bind.TransactOpts, spender common.Address, amount *big.Int) (*types.Transaction, error)
	Withdraw(opts *bind.TransactOpts, wad *big.Int) (*types.Transaction, error)
}

// evmSignerPool holds pre-funded EOA wallets with round-robin access; mirrors the Solana devenv SignerPool.
type evmSignerPool struct {
	users   []*bind.TransactOpts
	index   atomic.Uint32
	weth    wethOps
	confirm cldfevm.ConfirmFunc
}

// initEVMSignerPool verifies each wallet is funded and wraps + approves WETH for fees.
// Wallets are provisioned input (the chain's configured users): the test never moves ETH between accounts.
func initEVMSignerPool(ctx context.Context, chain cldfevm.Chain, wethAddr, routerAddr common.Address, users []*bind.TransactOpts) (*evmSignerPool, error) {
	pool, err := newEVMSignerPool(users)
	if err != nil {
		return nil, err
	}
	weth, err := weth9.NewWETH9(wethAddr, chain.Client)
	if err != nil {
		return nil, fmt.Errorf("bind WETH %s for selector %d: %w", wethAddr, chain.Selector, err)
	}
	pool.weth = weth
	pool.confirm = chain.Confirm

	if err := verifyWalletETH(ctx, chain, weth, pool.users); err != nil {
		return nil, err
	}
	for i, user := range pool.users {
		if err := ensureWalletWETH(ctx, chain, weth, user, routerAddr); err != nil {
			return nil, fmt.Errorf("prepare WETH for wallet %d (%s): %w", i, user.From, err)
		}
	}
	poolLog.Info().
		Uint64("chainSelector", chain.Selector).
		Int("poolSize", len(pool.users)).
		Msg("Verified EVM signer pool wallets")
	return pool, nil
}

// newEVMSignerPool wraps the already-built user transactors; it does no RPC.
func newEVMSignerPool(users []*bind.TransactOpts) (*evmSignerPool, error) {
	if len(users) < 1 {
		return nil, fmt.Errorf("need at least 1 pool wallet, got %d", len(users))
	}
	return &evmSignerPool{users: users}, nil
}

// NextUser returns the next wallet, round-robin.
func (p *evmSignerPool) NextUser() *bind.TransactOpts {
	idx := p.index.Add(1) - 1
	return p.users[idx%uint32(len(p.users))]
}

// verifyWalletETH fails fast, listing every wallet below the native floor:
// minWalletETH minus usable WETH (capped at the requirement). Reads latest state.
func verifyWalletETH(ctx context.Context, chain cldfevm.Chain, weth *weth9.WETH9, users []*bind.TransactOpts) error {
	base := new(big.Int).Mul(big.NewInt(minWalletETH), big.NewInt(params.Ether))
	required := big.NewInt(requiredWETHBalanceForLoad)
	var underfunded []string
	for _, user := range users {
		bal, err := chain.Client.BalanceAt(ctx, user.From, nil)
		if err != nil {
			return fmt.Errorf("read balance for %s: %w", user.From, err)
		}
		wethBal, err := weth.BalanceOf(&bind.CallOpts{Context: ctx}, user.From)
		if err != nil {
			return fmt.Errorf("read WETH balance for %s: %w", user.From, err)
		}
		floor := new(big.Int).Set(base)
		if wethBal.Cmp(required) < 0 {
			floor.Sub(floor, wethBal) // the wallet still wraps this deficit from native
		} else {
			floor.Sub(floor, required)
		}
		if bal.Cmp(floor) < 0 {
			eth, _ := new(big.Float).Quo(new(big.Float).SetInt(bal), big.NewFloat(params.Ether)).Float64()
			underfunded = append(underfunded, fmt.Sprintf("%s (%.3f ETH)", user.From, eth))
		}
	}
	if len(underfunded) > 0 {
		return fmt.Errorf("wallets below %d ETH minus usable WETH; fund them (set PRIVATE_KEY_1..N in the devenv env): %v", minWalletETH, underfunded)
	}
	return nil
}

// ensureWalletWETH wraps the WETH deficit from the wallet's own ETH and approves the router,
// mirroring ensureUserWETHBalanceAndApproval.
func ensureWalletWETH(ctx context.Context, chain cldfevm.Chain, weth wethOps, user *bind.TransactOpts, routerAddr common.Address) error {
	required := big.NewInt(requiredWETHBalanceForLoad)

	wethBal, err := weth.BalanceOf(&bind.CallOpts{Context: ctx}, user.From)
	if err != nil {
		return fmt.Errorf("read WETH balance: %w", err)
	}
	if wethBal.Cmp(required) < 0 {
		// Per-op copy: pool transactors ignore the caller's ctx, so Deposit must get it here.
		depositOpts := *user
		depositOpts.Value = new(big.Int).Sub(required, wethBal)
		depositOpts.Context = ctx
		tx, err := weth.Deposit(&depositOpts)
		if err != nil {
			return fmt.Errorf("deposit WETH: %w", err)
		}
		if _, err := chain.Confirm(tx); err != nil {
			return fmt.Errorf("confirm WETH deposit: %w", err)
		}
	}

	// The allowance covers the whole balance: the router pulls per-send fees against it.
	allowance := required
	if wethBal.Cmp(allowance) > 0 {
		allowance = wethBal
	}
	approveOpts := *user
	approveOpts.Context = ctx
	tx, err := weth.Approve(&approveOpts, routerAddr, allowance)
	if err != nil {
		return fmt.Errorf("approve router for WETH: %w", err)
	}
	if _, err := chain.Confirm(tx); err != nil {
		return fmt.Errorf("confirm WETH approve: %w", err)
	}
	return nil
}

// releaseWETH unwraps each wallet's WETH back to native, skipping busy wallets.
func (p *evmSignerPool) releaseWETH(ctx context.Context, busy map[common.Address]struct{}) error {
	for i, user := range p.users {
		if _, unsettled := busy[user.From]; unsettled {
			poolLog.Info().Str("wallet", user.From.Hex()).Msg("Skipping WETH unwrap: wallet has unsettled txs")
			continue
		}
		bal, err := p.weth.BalanceOf(&bind.CallOpts{Context: ctx}, user.From)
		if err != nil {
			return fmt.Errorf("read WETH balance for wallet %d: %w", i, err)
		}
		if bal.Sign() == 0 {
			continue
		}
		// Per-op copy so the withdraw RPC honors the caller's deadline.
		withdrawOpts := *user
		withdrawOpts.Context = ctx
		tx, err := p.weth.Withdraw(&withdrawOpts, bal)
		if err != nil {
			return fmt.Errorf("withdraw WETH for wallet %d: %w", i, err)
		}
		if _, err := p.confirm(tx); err != nil {
			return fmt.Errorf("confirm WETH withdraw for wallet %d: %w", i, err)
		}
		poolLog.Info().
			Str("wallet", user.From.Hex()).
			Str("amountWei", bal.String()).
			Msg("Unwrapped surplus WETH back to native")
	}
	return nil
}
