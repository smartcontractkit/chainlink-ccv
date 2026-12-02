package e2e

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync/atomic"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/params"

	cldfevm "github.com/smartcontractkit/chainlink-deployments-framework/chain/evm"
	"github.com/smartcontractkit/chainlink-evm/gethwrappers/shared/generated/initial/weth9"

	chain_selectors "github.com/smartcontractkit/chain-selectors"

	ccv "github.com/smartcontractkit/chainlink-ccv/build/devenv"
)

const (
	// signerKeysEnvVar holds comma-separated hex private keys, one per load wallet.
	signerKeysEnvVar = "LOAD_TEST_EVM_SIGNER_KEYS"
	// minWalletETH is the per-wallet native floor: gas plus the WETH fee deposit.
	minWalletETH = 2
)

var poolLog = ccv.Plog.With().Str("component", "evm-signer-pool").Logger()

// loadTestSignerKeys parses comma-separated hex private keys from
// LOAD_TEST_EVM_SIGNER_KEYS, one per load wallet. Unset or empty returns nil
// (single-deployer behavior).
func loadTestSignerKeys() ([]*ecdsa.PrivateKey, error) {
	v := os.Getenv(signerKeysEnvVar)
	if v == "" {
		return nil, nil
	}
	var (
		keys []*ecdsa.PrivateKey
		seen = map[common.Address]struct{}{}
	)
	for i, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(part), "0x"))
		if part == "" {
			continue
		}
		key, err := crypto.HexToECDSA(part)
		if err != nil {
			return nil, fmt.Errorf("parse %s entry %d: %w", signerKeysEnvVar, i, err)
		}
		addr := crypto.PubkeyToAddress(key.PublicKey)
		if _, dup := seen[addr]; dup {
			return nil, fmt.Errorf("%s entry %d duplicates address %s", signerKeysEnvVar, i, addr)
		}
		seen[addr] = struct{}{}
		keys = append(keys, key)
	}
	return keys, nil
}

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
// Wallets are provisioned input (keys from the env): the test never moves ETH between accounts.
func initEVMSignerPool(ctx context.Context, chain cldfevm.Chain, wethAddr, routerAddr common.Address, keys []*ecdsa.PrivateKey) (*evmSignerPool, error) {
	chainIDNum, err := chain_selectors.ChainIdFromSelector(chain.Selector)
	if err != nil {
		return nil, fmt.Errorf("resolve chain id for selector %d: %w", chain.Selector, err)
	}
	pool, err := newEVMSignerPool(keys, new(big.Int).SetUint64(chainIDNum))
	if err != nil {
		return nil, err
	}
	weth, err := weth9.NewWETH9(wethAddr, chain.Client)
	if err != nil {
		return nil, fmt.Errorf("bind WETH %s for selector %d: %w", wethAddr, chain.Selector, err)
	}
	pool.weth = weth
	pool.confirm = chain.Confirm

	if err := verifyWalletETH(ctx, chain, pool.users); err != nil {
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

func newEVMSignerPool(keys []*ecdsa.PrivateKey, chainID *big.Int) (*evmSignerPool, error) {
	if len(keys) < 2 {
		return nil, fmt.Errorf("need at least 2 signer keys, got %d", len(keys))
	}
	users := make([]*bind.TransactOpts, len(keys))
	for i, key := range keys {
		user, err := bind.NewKeyedTransactorWithChainID(key, chainID)
		if err != nil {
			return nil, fmt.Errorf("create transactor %d: %w", i, err)
		}
		users[i] = user
	}
	return &evmSignerPool{users: users}, nil
}

// NextUser returns the next wallet, round-robin.
func (p *evmSignerPool) NextUser() *bind.TransactOpts {
	idx := p.index.Add(1) - 1
	return p.users[idx%uint32(len(p.users))]
}

// verifyWalletETH fails fast, listing every wallet below the native floor. The check
// reads latest state: a wallet funded seconds ago may need a retry once the RPC view settles.
func verifyWalletETH(ctx context.Context, chain cldfevm.Chain, users []*bind.TransactOpts) error {
	minBal := new(big.Int).Mul(big.NewInt(minWalletETH), big.NewInt(params.Ether))
	var underfunded []string
	for _, user := range users {
		bal, err := chain.Client.BalanceAt(ctx, user.From, nil)
		if err != nil {
			return fmt.Errorf("read balance for %s: %w", user.From, err)
		}
		if bal.Cmp(minBal) < 0 {
			eth, _ := new(big.Float).Quo(new(big.Float).SetInt(bal), big.NewFloat(params.Ether)).Float64()
			underfunded = append(underfunded, fmt.Sprintf("%s (%.3f ETH)", user.From, eth))
		}
	}
	if len(underfunded) > 0 {
		return fmt.Errorf("wallets below %d ETH; fund them (keys come from %s): %v", minWalletETH, signerKeysEnvVar, underfunded)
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

	approveOpts := *user
	approveOpts.Context = ctx
	tx, err := weth.Approve(&approveOpts, routerAddr, required)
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
