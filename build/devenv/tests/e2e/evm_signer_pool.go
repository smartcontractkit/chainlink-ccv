package e2e

import (
	"context"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"sync/atomic"

	"github.com/ethereum/go-ethereum"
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
	// poolSizeEnvVar matches the Solana devenv signer-pool input so CI configures both guns the same way.
	poolSizeEnvVar       = "LOAD_TEST_POOL_SIZE"
	maxEVMSignerPoolSize = 20
	// evmPoolFundingETH funds each wallet: 1 ETH for gas plus 1 ETH wrapped into WETH for fees.
	evmPoolFundingETH = 2
	// fundRetries is the per-wallet attempt count for the funding sequence.
	fundRetries = 3
)

var (
	// minFeeCap floors the EIP-1559 fee cap: Sepolia's suggested price can sit at the 7-wei
	// base-fee floor (feeCap == baseFee+tip, zero headroom), where block producers reverted
	// plain transfers twice (CI run 46501628115). 1 gwei is still dust on testnets.
	minFeeCap = big.NewInt(params.GWei)
)

var poolLog = ccv.Plog.With().Str("component", "evm-signer-pool").Logger()

// loadTestPoolSize parses the signer pool size for the EVM load gun. Unset,
// unparsable, or <= 1 disables the pool (single-deployer behavior).
func loadTestPoolSize() int {
	v := os.Getenv(poolSizeEnvVar)
	if v == "" {
		return 1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 1 {
		return 1
	}
	return n
}

// evmSignerPool holds funded EOA wallets with round-robin access; mirrors the Solana devenv SignerPool.
type evmSignerPool struct {
	chain cldfevm.Chain
	weth  *weth9.WETH9
	users []*bind.TransactOpts
	index atomic.Uint32
}

// initEVMSignerPool generates n wallets and funds each from the deployer: ETH for gas, WETH for fees.
func initEVMSignerPool(ctx context.Context, chain cldfevm.Chain, wethAddr, routerAddr common.Address, n int) (*evmSignerPool, error) {
	chainIDNum, err := chain_selectors.ChainIdFromSelector(chain.Selector)
	if err != nil {
		return nil, fmt.Errorf("resolve chain id for selector %d: %w", chain.Selector, err)
	}
	chainID := new(big.Int).SetUint64(chainIDNum)
	pool, err := newEVMSignerPool(n, chainID)
	if err != nil {
		return nil, err
	}
	weth, err := weth9.NewWETH9(wethAddr, chain.Client)
	if err != nil {
		return nil, fmt.Errorf("bind WETH %s for selector %d: %w", wethAddr, chain.Selector, err)
	}
	pool.chain = chain
	pool.weth = weth

	fundAmount := new(big.Int).Mul(big.NewInt(evmPoolFundingETH), big.NewInt(params.Ether))
	for i, user := range pool.users {
		if err := fundWallet(ctx, chain, pool.weth, user, routerAddr, fundAmount); err != nil {
			// Never strand funds: sweep wallets funded so far back to the deployer.
			pool.drain(ctx)
			return nil, fmt.Errorf("fund wallet %d: %w", i, err)
		}
	}
	poolLog.Info().
		Uint64("chainSelector", chain.Selector).
		Int("poolSize", n).
		Str("ethPerWallet", fundAmount.String()).
		Str("wethPerWallet", big.NewInt(requiredWETHBalanceForLoad).String()).
		Msg("Initialized and funded EVM signer pool")
	return pool, nil
}

func newEVMSignerPool(n int, chainID *big.Int) (*evmSignerPool, error) {
	if n <= 1 || n > maxEVMSignerPoolSize {
		return nil, fmt.Errorf("signer pool size must be between 2 and %d, got %d", maxEVMSignerPoolSize, n)
	}
	users := make([]*bind.TransactOpts, n)
	for i := range users {
		key, err := crypto.GenerateKey()
		if err != nil {
			return nil, fmt.Errorf("generate keypair %d: %w", i, err)
		}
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
	return p.users[idx%uint32(len(p.users))] //nolint:gosec // len bounded by maxEVMSignerPoolSize
}

// drain sweeps remaining WETH and ETH back to the deployer, best effort (mirrors Solana DrainSignerPool).
func (p *evmSignerPool) drain(ctx context.Context) {
	deployer := p.chain.DeployerKey.From
	totalWETH, totalETH := new(big.Int), new(big.Int)

	for _, user := range p.users {
		wallet := user.From.String()

		wethBalance, err := p.weth.BalanceOf(&bind.CallOpts{Context: ctx}, user.From)
		if err != nil {
			poolLog.Warn().Str("wallet", wallet).Err(err).Msg("drain: failed to read WETH balance, skipping")
			continue
		}
		if wethBalance.Sign() > 0 {
			opts := *user
			tx, err := p.weth.Transfer(&opts, deployer, wethBalance)
			if err != nil {
				poolLog.Warn().Str("wallet", wallet).Err(err).Msg("drain: failed to transfer WETH, skipping")
				continue
			}
			if _, err := p.chain.Confirm(tx); err != nil {
				poolLog.Warn().Str("wallet", wallet).Err(err).Msg("drain: failed to confirm WETH transfer, skipping")
				continue
			}
			totalWETH.Add(totalWETH, wethBalance)
		}

		ethBalance, err := p.chain.Client.BalanceAt(ctx, user.From, nil)
		if err != nil {
			poolLog.Warn().Str("wallet", wallet).Err(err).Msg("drain: failed to get balance, skipping")
			continue
		}
		// Sweep balance minus the worst-case transfer cost (fee cap x2 headroom).
		feeCap, err := suggestedFeeCap(ctx, p.chain)
		if err != nil {
			poolLog.Warn().Str("wallet", wallet).Err(err).Msg("drain: failed to suggest gas price, skipping")
			continue
		}
		cost := feeCap.Mul(feeCap, big.NewInt(2*21000))
		sendAmount := new(big.Int).Sub(ethBalance, cost)
		if sendAmount.Sign() <= 0 {
			continue
		}
		if err := sendETH(ctx, p.chain, user, deployer, sendAmount); err != nil {
			poolLog.Warn().Str("wallet", wallet).Err(err).Msg("drain: failed to sweep ETH, skipping")
			continue
		}
		totalETH.Add(totalETH, sendAmount)
	}

	poolLog.Info().
		Uint64("chainSelector", p.chain.Selector).
		Int("poolSize", len(p.users)).
		Str("totalWETH", totalWETH.String()).
		Str("totalETH", totalETH.String()).
		Msg("Drained EVM signer pool funds back to deployer")
}

// depositAndApproveWETH wraps requiredWETHBalanceForLoad and approves the router, mirroring ensureUserWETHBalanceAndApproval.
func depositAndApproveWETH(ctx context.Context, chain cldfevm.Chain, weth *weth9.WETH9, user *bind.TransactOpts, routerAddr common.Address) error {
	required := big.NewInt(requiredWETHBalanceForLoad)

	user.Value = required
	tx, err := weth.Deposit(user)
	if err != nil {
		return fmt.Errorf("deposit WETH: %w", err)
	}
	if _, err := chain.Confirm(tx); err != nil {
		return fmt.Errorf("confirm WETH deposit: %w", err)
	}

	user.Value = nil
	tx, err = weth.Approve(user, routerAddr, required)
	if err != nil {
		return fmt.Errorf("approve router for WETH: %w", err)
	}
	if _, err := chain.Confirm(tx); err != nil {
		return fmt.Errorf("confirm WETH approve: %w", err)
	}
	return nil
}

// fundWallet sends gas ETH then wraps+approves WETH, retrying the pair on failure.
// Skip the re-send when the wallet already holds the amount: a stale RPC balance view
// must not double-fund the wallet (CI run 46523316089 burned 2x ETH per wallet this way).
func fundWallet(ctx context.Context, chain cldfevm.Chain, weth *weth9.WETH9, user *bind.TransactOpts, router common.Address, amount *big.Int) error {
	var err error
	for attempt := 1; attempt <= fundRetries; attempt++ {
		bal, balErr := chain.Client.BalanceAt(ctx, user.From, nil)
		if balErr != nil {
			return fmt.Errorf("read wallet balance: %w", balErr)
		}
		if bal.Cmp(amount) >= 0 {
			err = nil
		} else if err = sendETH(ctx, chain, chain.DeployerKey, user.From, amount); err != nil {
			poolLog.Warn().Int("attempt", attempt).Err(err).Msg("funding transfer failed, retrying")
			continue
		}
		if err = depositAndApproveWETH(ctx, chain, weth, user, router); err != nil {
			poolLog.Warn().Int("attempt", attempt).Err(err).Msg("WETH deposit/approve failed, retrying")
			continue
		}
		return nil
	}
	return err
}

// suggestedFeeCap returns the chain's suggested gas price, floored at minFeeCap.
func suggestedFeeCap(ctx context.Context, chain cldfevm.Chain) (*big.Int, error) {
	feeCap, err := chain.Client.SuggestGasPrice(ctx)
	if err != nil {
		return nil, err
	}
	if feeCap.Cmp(minFeeCap) < 0 {
		return new(big.Int).Set(minFeeCap), nil
	}
	return feeCap, nil
}

// sendETH transfers native ETH from a funded account with an EIP-1559 tx,
// mirroring CCIP17EVM.TransferNative's fee handling.
func sendETH(ctx context.Context, chain cldfevm.Chain, from *bind.TransactOpts, to common.Address, value *big.Int) error {
	chainIDNum, err := chain_selectors.ChainIdFromSelector(chain.Selector)
	if err != nil {
		return fmt.Errorf("resolve chain id for selector %d: %w", chain.Selector, err)
	}
	chainID := new(big.Int).SetUint64(chainIDNum)
	feeCap, err := suggestedFeeCap(ctx, chain)
	if err != nil {
		return fmt.Errorf("suggest gas price: %w", err)
	}
	tipCap, err := chain.Client.SuggestGasTipCap(ctx)
	if err != nil {
		return fmt.Errorf("suggest gas tip cap: %w", err)
	}
	// SuggestGasPrice may return a value below the current miner tip on EIP-1559
	// chains, causing "max priority fee per gas higher than max fee per gas" reverts.
	if tipCap.Cmp(feeCap) > 0 {
		feeCap = new(big.Int).Set(tipCap)
	}
	nonce, err := chain.Client.PendingNonceAt(ctx, from.From)
	if err != nil {
		return fmt.Errorf("fetch nonce for %s: %w", from.From, err)
	}
	// EIP-8037 (Glamsterdam Sepolia): fresh-account transfers need ~207k gas, so estimate.
	gasLimit := uint64(210000)
	if est, err := chain.Client.EstimateGas(ctx, ethereum.CallMsg{
		From:  from.From,
		To:    &to,
		Value: value,
	}); err == nil {
		gasLimit = est + est/5
	}
	tx := types.NewTx(&types.DynamicFeeTx{
		ChainID:   chainID,
		Nonce:     nonce,
		To:        &to,
		Value:     value,
		Gas:       gasLimit,
		GasFeeCap: feeCap,
		GasTipCap: tipCap,
	})
	signed, err := from.Signer(from.From, tx)
	if err != nil {
		return fmt.Errorf("sign transfer: %w", err)
	}
	if err := chain.Client.SendTransaction(ctx, signed); err != nil {
		return fmt.Errorf("send transfer: %w", err)
	}
	if _, err := chain.Confirm(signed); err != nil {
		return fmt.Errorf("confirm transfer: %w", err)
	}
	return nil
}
