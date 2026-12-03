package e2e

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"

	"github.com/smartcontractkit/chainlink-ccip/chains/evm/deployment/v1_0_0/operations/weth"
	routeroperations "github.com/smartcontractkit/chainlink-ccip/chains/evm/deployment/v1_2_0/operations/router"
	"github.com/smartcontractkit/chainlink-ccip/chains/evm/deployment/v2_0_0/operations/mock_receiver_v2"
	onrampoperations "github.com/smartcontractkit/chainlink-ccip/chains/evm/deployment/v2_0_0/operations/onramp"
	"github.com/smartcontractkit/chainlink-ccip/chains/evm/deployment/v2_0_0/versioned_verifier_resolver"
	"github.com/smartcontractkit/chainlink-ccip/chains/evm/gobindings/generated/latest/onramp"
	routerwrapper "github.com/smartcontractkit/chainlink-ccip/chains/evm/gobindings/generated/v1_2_0/router"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	"github.com/smartcontractkit/chainlink-deployments-framework/datastore"
	"github.com/smartcontractkit/chainlink-deployments-framework/deployment"
	"github.com/smartcontractkit/chainlink-testing-framework/wasp"

	ccv "github.com/smartcontractkit/chainlink-ccv/build/devenv"
	"github.com/smartcontractkit/chainlink-ccv/build/devenv/cciptestinterfaces"
	ccldf "github.com/smartcontractkit/chainlink-ccv/build/devenv/cldf"
	devenvcommon "github.com/smartcontractkit/chainlink-ccv/build/devenv/common"
	"github.com/smartcontractkit/chainlink-ccv/build/devenv/evm"
	"github.com/smartcontractkit/chainlink-ccv/build/devenv/tests/e2e/load"
)

type NonceKey struct {
	Selector uint64
	Address  string
}

type GasKey struct {
	Selector     uint64
	DestSelector uint64
	DataLen      int
}

// Compile time interface conformance check.
var _ load.LoadGun = (*EVMTXGun)(nil)

// gunConfig is the wiring frozen by the constructors; Call goroutines read it concurrently and never write it.
type gunConfig struct {
	testConfig      *load.TestProfileConfig
	e               *deployment.Environment
	impl            map[uint64]cciptestinterfaces.CCIP17
	srcSelectors    []uint64
	destSelectors   []uint64
	messageProfiles []load.MessageProfileConfig
	userSelector    map[uint64]func() *bind.TransactOpts
	// executorArgsForSenders holds the per-wallet executor args passed to BuildV3ExtraArgs.
	// When set, every pool wallet needs an entry.
	executorArgsForSenders map[common.Address]any
	tokenReceiverParams    any // optional, passed to BuildV3ExtraArgs
	tokenArgsParams        any // optional, passed to BuildV3ExtraArgs

	// fireAndForget submits EVM txs without waiting for confirmation; background
	// workers poll receipts and push SentMessage with block-timestamp SentTime.
	fireAndForget bool
	router        map[uint64]*routerwrapper.Router
	routerAddr    map[uint64]common.Address
	onRampFilter  map[uint64]*onramp.OnRampFilterer
	evmBackend    map[uint64]evmChainBackend
	ccipSentTopic common.Hash
}

// EVMTXGun is a load gun that sends CCIP messages from EVM source chains.
//
// Send modes:
//   - Normal: Call waits for the receipt, then publishes the sent message.
//   - Fire-and-forget (WithFireAndForget): Call submits the tx and returns
//     immediately. Use it under high load: waiting for receipts in Call holds
//     gun goroutines and RPC calls can time out before the tx lands. Receipt
//     workers then poll each pending tx, and on landing publish the CCIP
//     message ID with the block timestamp, so the run summary stays complete.
//
// Multiple senders: the devenv's configured users (deployer + PRIVATE_KEY_1..N) round-robin
// as the sender pool. Call PrepareSignerPools before sending; it fund-checks and wraps +
// approves WETH for fees. ReleaseWETH unwraps the surplus at teardown.
type EVMTXGun struct {
	gunConfig
	sentMsgCh chan load.SentMessage // Channel for real-time message notifications
	closeOnce sync.Once             // Ensure channel is closed only once
	// closeMu guards CloseSentChannel: wasp abandons timed-out Call goroutines, so a straggler can reach a send after teardown.
	closeMu     sync.RWMutex
	closed      bool
	shutdownCh  chan struct{} // wakes senders parked on full channels during teardown
	abandonCh   chan struct{} // stops receipt workers when the drain budget expires
	nonce       sync.Map      // map[NonceKey]*uint64
	gasLimit    sync.Map      // map[GasKey]uint64
	pendingCh   chan pendingTx
	fafWg       sync.WaitGroup
	signerPools map[uint64]*evmSignerPool // per source chain; filled by PrepareSignerPools
	pending     sync.Map                  // map[common.Hash]pendingTx
	sendWg      sync.WaitGroup
}

// receiptDrainBudget bounds the FAF receipt wait at close so a stuck fetch can't stall teardown.
var receiptDrainBudget = 30 * time.Second

// sweepFlushBudget bounds the close sweep's wait on a full sentMsgCh: a live-but-slow
// consumer still gets the failures, a stuck one cannot stall teardown.
var sweepFlushBudget = 5 * time.Second

// sendDrainBudget bounds the close wait for in-flight CcipSend RPCs to store their hash.
var sendDrainBudget = 10 * time.Second

// sendBudget bounds one Call so a stuck RPC fails the iteration instead of hanging the worker.
var sendBudget = 2 * time.Minute

var gunLog = ccv.Plog.With().Str("component", "evm-gun").Logger()

// CloseSentChannel closes the sent messages channel to signal no more messages will be sent.
// Unsettled fire-and-forget submissions are published as failed sends before the close.
func (m *EVMTXGun) CloseSentChannel() {
	m.closeOnce.Do(func() {
		// close(shutdownCh) first: parked Call senders hold closeMu.RLock.
		close(m.shutdownCh)
		m.closeMu.Lock()
		m.closed = true
		m.closeMu.Unlock()
		// Bounded wait: in-flight CcipSend RPCs store their hash before the sweep counts it.
		sendDone := make(chan struct{})
		go func() {
			defer close(sendDone)
			m.sendWg.Wait()
		}()
		select {
		case <-sendDone:
		case <-time.After(sendDrainBudget):
			gunLog.Warn().Msg("in-flight sends unfinished at close: their records may miss run totals")
		}
		if m.fireAndForget {
			close(m.pendingCh)
			done := make(chan struct{})
			go func() {
				defer close(done)
				m.fafWg.Wait()
			}()
			select {
			case <-done:
			case <-time.After(receiptDrainBudget):
				// stuck fetches: workers stop at the abandon close below
			}
		}
		m.closeMu.Lock()
		defer m.closeMu.Unlock()
		// Under the sweep's write lock: a worker seeing this knows the sweep already ran.
		close(m.abandonCh)
		m.sweepPendingLocked()
		close(m.sentMsgCh)
	})
}

// sweepPendingLocked accounts for submissions that never settled as failed sends.
// Entries stay in the map: ReleaseWETH skips those wallets because their tx may still mine.
// Each send waits up to sweepFlushBudget for a live consumer, then drops with a counted warning.
func (m *EVMTXGun) sweepPendingLocked() {
	deadline := time.Now().Add(sweepFlushBudget)
	dropped := 0
	m.pending.Range(func(_, v any) bool {
		if time.Now().Before(deadline) {
			select {
			case m.sentMsgCh <- failedPending(v.(pendingTx), time.Now()):
				return true
			case <-time.After(time.Until(deadline)):
			}
		}
		// note: a stuck consumer loses these records from run totals;
		// could consider adding dropped count separately form sent/failed.
		dropped++
		return true
	})
	if dropped > 0 {
		gunLog.Warn().Int("dropped", dropped).
			Msg("SentMsgCh full with no consumer: unsettled txs dropped from run totals")
	}
}

// beginSend registers an in-flight CcipSend before the RPC so close can wait for its hash.
func (m *EVMTXGun) beginSend() bool {
	m.closeMu.RLock()
	defer m.closeMu.RUnlock()
	if m.closed {
		return false
	}
	m.sendWg.Add(1)
	return true
}

// sendPending stores the submission under closeMu before queuing, so the close sweep never misses it.
func (m *EVMTXGun) sendPending(p pendingTx) {
	m.closeMu.RLock()
	defer m.closeMu.RUnlock()
	if m.closed {
		// Tx landed after close: keep it pending so ReleaseWETH skips the wallet.
		// The sweep may still count it; both channels are closed, so no send happens here.
		m.pending.Store(p.txHash, p)
		return
	}
	m.pending.Store(p.txHash, p)
	select {
	case m.pendingCh <- p:
	case <-m.shutdownCh:
	}
}

// publish pushes a settled send from the Call path, holding closeMu through the send.
func (m *EVMTXGun) publish(msg load.SentMessage) {
	m.closeMu.RLock()
	defer m.closeMu.RUnlock()
	if m.closed {
		return
	}
	select {
	case m.sentMsgCh <- msg:
	case <-m.shutdownCh:
	}
}

// SentMessages returns the sent message channel for the verification pipeline.
func (m *EVMTXGun) SentMessages() <-chan load.SentMessage {
	return m.sentMsgCh
}

func NewEVMTransactionGun(_ *ccv.Cfg, e *deployment.Environment, _ []uint64, impls map[uint64]cciptestinterfaces.CCIP17, srcSelectors, destSelectors []uint64) (*EVMTXGun, error) {
	userSelector := make(map[uint64]func() *bind.TransactOpts)
	for _, chain := range srcSelectors {
		evmImpl, ok := impls[chain].(evm.EVMOptions)
		if !ok {
			return nil, fmt.Errorf("selector %d does not implement EVMOptions", chain)
		}
		userSelector[chain] = evmImpl.GetRoundRobinUser()
	}
	g := &EVMTXGun{
		gunConfig: gunConfig{
			e:             e,
			impl:          impls,
			srcSelectors:  srcSelectors,
			destSelectors: destSelectors,
			userSelector:  userSelector,
		},
		sentMsgCh:  make(chan load.SentMessage, load.SentMessageChannelBufferSize),
		shutdownCh: make(chan struct{}),
		abandonCh:  make(chan struct{}),
	}
	if err := g.initRouterAddrs(e, srcSelectors); err != nil {
		return nil, err
	}
	return g, nil
}

// EVMTXGunOption configures an EVMTXGun at construction time.
type EVMTXGunOption func(*EVMTXGun)

// SetExecutorArgsForSenders sets the per-wallet executor args passed to BuildV3ExtraArgs; every pool wallet needs an entry.
func (m *EVMTXGun) SetExecutorArgsForSenders(args map[common.Address]any) {
	m.executorArgsForSenders = args
}

// WithTokenReceiverParams sets the tokenReceiverParams passed to BuildV3ExtraArgs.
// Params are forwarded to the destination chain's MessageV3Destination.GetTokenReceiver implementation (applied for all destinations used by this gun).
func WithTokenReceiverParams(params any) EVMTXGunOption {
	return func(g *EVMTXGun) {
		g.tokenReceiverParams = params
	}
}

// WithTokenArgsParams sets the tokenArgsParams passed to BuildV3ExtraArgs.
// Params are forwarded to the destination chain's MessageV3Destination.GetTokenArgs implementation (applied for all destinations used by this gun).
func WithTokenArgsParams(params any) EVMTXGunOption {
	return func(g *EVMTXGun) {
		g.tokenArgsParams = params
	}
}

// WithFireAndForget enables fire-and-forget mode: EVM txs are submitted without
// waiting for confirmation in SendChainMessage (GetFee + TransactionReceipt) that normal load gun uses,
// and background receipt workers push SentMessage with the block timestamp as SentTime. Requires an EVM chain as source.
func WithFireAndForget() EVMTXGunOption {
	return func(g *EVMTXGun) {
		g.fireAndForget = true
	}
}

func NewEVMTransactionGunFromTestConfig(cfg *ccv.Cfg, testProfile *load.TestProfileConfig, messageProfiles []load.MessageProfileConfig, e *deployment.Environment, impls map[uint64]cciptestinterfaces.CCIP17, opts ...EVMTXGunOption) (*EVMTXGun, error) {
	srcSelectors := make([]uint64, 0, len(testProfile.ChainsAsSource))
	destSelectors := make([]uint64, 0, len(testProfile.ChainsAsDest))
	for _, chain := range testProfile.ChainsAsSource {
		chainSelector, _ := strconv.ParseUint(chain.Selector, 10, 64)
		srcSelectors = append(srcSelectors, chainSelector)
	}
	for _, chain := range testProfile.ChainsAsDest {
		chainSelector, _ := strconv.ParseUint(chain.Selector, 10, 64)
		destSelectors = append(destSelectors, chainSelector)
	}

	userSelector := make(map[uint64]func() *bind.TransactOpts)
	for _, chain := range srcSelectors {
		if evmImpl, ok := impls[chain].(evm.EVMOptions); ok {
			userSelector[chain] = evmImpl.GetRoundRobinUser()
		}
	}

	g := &EVMTXGun{
		gunConfig: gunConfig{
			testConfig:      testProfile,
			e:               e,
			impl:            impls,
			srcSelectors:    srcSelectors,
			destSelectors:   destSelectors,
			messageProfiles: messageProfiles,
			userSelector:    userSelector,
		},
		sentMsgCh:  make(chan load.SentMessage, load.SentMessageChannelBufferSize),
		shutdownCh: make(chan struct{}),
		abandonCh:  make(chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(g)
		}
	}

	if err := g.initRouterAddrs(e, srcSelectors); err != nil {
		return nil, err
	}
	if g.fireAndForget {
		if err := g.initFireAndForget(e, srcSelectors); err != nil {
			return nil, err
		}
	}
	return g, nil
}

// initRouterAddrs resolves the deployed Router per source chain once, at construction.
func (g *EVMTXGun) initRouterAddrs(e *deployment.Environment, srcSelectors []uint64) error {
	g.routerAddr = make(map[uint64]common.Address, len(srcSelectors))
	for _, selector := range srcSelectors {
		addr, err := evm.ResolveContractAddr(e.DataStore, selector, datastore.ContractType(routeroperations.ContractType), semver.MustParse(routeroperations.Deploy.Version()))
		if err != nil {
			return fmt.Errorf("resolve router for %d: %w", selector, err)
		}
		g.routerAddr[selector] = addr
	}
	return nil
}

// initFireAndForget resolves per-source EVM infra (router, onramp filter, backend)
// needed for direct CcipSend submission and receipt polling, then starts workers.
func (g *EVMTXGun) initFireAndForget(e *deployment.Environment, srcSelectors []uint64) error {
	evmChains := e.BlockChains.EVMChains()
	g.router = make(map[uint64]*routerwrapper.Router, len(srcSelectors))
	g.onRampFilter = make(map[uint64]*onramp.OnRampFilterer, len(srcSelectors))
	g.evmBackend = make(map[uint64]evmChainBackend, len(srcSelectors))
	g.pendingCh = make(chan pendingTx, load.PendingMessageChannelBufferSize)
	g.shutdownCh = make(chan struct{})
	g.ccipSentTopic = onramp.OnRampCCIPMessageSent{}.Topic()

	for _, selector := range srcSelectors {
		srcChain, ok := evmChains[selector]
		if !ok {
			return fmt.Errorf("EVM chain %d not found in CLDF environment", selector)
		}

		r, err := routerwrapper.NewRouter(g.routerAddr[selector], srcChain.Client)
		if err != nil {
			return fmt.Errorf("create router wrapper for %d: %w", selector, err)
		}
		g.router[selector] = r

		onRampAddr, err := evm.ResolveContractAddr(e.DataStore, selector, datastore.ContractType(onrampoperations.ContractType), semver.MustParse(onrampoperations.Deploy.Version()))
		if err != nil {
			return fmt.Errorf("resolve onramp for %d: %w", selector, err)
		}
		onRampFilter, err := onramp.NewOnRampFilterer(onRampAddr, srcChain.Client)
		if err != nil {
			return fmt.Errorf("create onramp filterer for %d: %w", selector, err)
		}
		g.onRampFilter[selector] = onRampFilter

		g.evmBackend[selector] = srcChain.Client
	}

	for range load.FAFReceiptWorkers {
		g.fafWg.Add(1)
		go g.receiptWorker()
	}
	return nil
}

// PrepareSignerPools readies every sender per source chain: fund-check, WETH wrap, router
// approval. Wallets are the chain's configured users (deployer + PRIVATE_KEY_1..N); a pool
// of one (deployer only) is valid. Call with a ctx before sending; any failure is an error.
func (g *EVMTXGun) PrepareSignerPools(ctx context.Context) error {
	g.signerPools = make(map[uint64]*evmSignerPool, len(g.srcSelectors))
	var errs []error
	for _, selector := range g.srcSelectors {
		chain, ok := g.e.BlockChains.EVMChains()[selector]
		if !ok {
			errs = append(errs, fmt.Errorf("EVM chain %d not found in CLDF environment", selector))
			continue
		}
		pool, err := g.initSignerPool(ctx, selector, chain.Users)
		if err != nil {
			errs = append(errs, fmt.Errorf("init signer pool for %d: %w", selector, err))
			continue
		}
		g.signerPools[selector] = pool
	}
	return errors.Join(errs...)
}

// initSignerPool verifies funding and wraps + approves WETH for one source chain.
func (g *EVMTXGun) initSignerPool(ctx context.Context, selector uint64, users []*bind.TransactOpts) (*evmSignerPool, error) {
	srcChain, ok := g.e.BlockChains.EVMChains()[selector]
	if !ok {
		return nil, fmt.Errorf("EVM chain %d not found in CLDF environment", selector)
	}
	wethRef, err := g.e.DataStore.Addresses().Get(
		datastore.NewAddressRefKey(
			selector,
			datastore.ContractType(weth.ContractType),
			semver.MustParse(weth.Deploy.Version()),
			""))
	if err != nil {
		return nil, fmt.Errorf("resolve WETH for signer pool %d: %w", selector, err)
	}
	routerAddr, ok := g.routerAddr[selector]
	if !ok {
		return nil, fmt.Errorf("router not resolved for signer pool %d; construct the gun via NewEVMTransactionGun", selector)
	}
	return initEVMSignerPool(ctx, srcChain, common.HexToAddress(wethRef.Address), routerAddr, users)
}

// SignerPoolAddresses returns all pool wallet addresses, or nil when the pool is disabled.
func (m *EVMTXGun) SignerPoolAddresses() []common.Address {
	if m.signerPools == nil {
		return nil
	}
	var addrs []common.Address
	for _, pool := range m.signerPools {
		for _, user := range pool.users {
			addrs = append(addrs, user.From)
		}
	}
	return addrs
}

// ReleaseWETH unwraps surplus WETH in every signer pool; call after the send phase.
// Wallets with unsettled fire-and-forget txs are skipped: their fee is charged when
// the tx mines, and an early withdraw would revert it.
func (m *EVMTXGun) ReleaseWETH(ctx context.Context) error {
	busy := make(map[common.Address]struct{})
	m.pending.Range(func(_, v any) bool {
		busy[v.(pendingTx).from] = struct{}{}
		return true
	})
	for selector, pool := range m.signerPools {
		if err := pool.releaseWETH(ctx, busy); err != nil {
			return fmt.Errorf("release WETH for pool %d: %w", selector, err)
		}
	}
	return nil
}

// executorArgsFor returns the per-wallet args; ok=false when args are set but this sender is unmapped.
func (m *EVMTXGun) executorArgsFor(sender common.Address) (any, bool) {
	if len(m.executorArgsForSenders) == 0 {
		return nil, true // destination needs no executor args
	}
	args, ok := m.executorArgsForSenders[sender]
	return args, ok
}

func (m *EVMTXGun) initNonce(key NonceKey, userAddress common.Address) error {
	if _, loaded := m.nonce.Load(key); loaded {
		return nil
	}

	var evmImpl evm.EVMOptions
	evmImpl, ok := m.impl[key.Selector].(evm.EVMOptions)
	if !ok {
		return fmt.Errorf("impl is not EVMOptions")
	}

	n, err := evmImpl.GetUserNonce(context.Background(), protocol.UnknownAddress(userAddress.Bytes()))
	if err != nil {
		return fmt.Errorf("failed to get pending nonce for selector %d: %w", key.Selector, err)
	}
	// Allocate a pointer so the stored value can be incremented atomically across
	// goroutines without replacing the map entry. LoadOrStore ensures exactly one
	// pointer wins even if multiple goroutines race through initialization.
	ptr := new(uint64)
	*ptr = n
	m.nonce.LoadOrStore(key, ptr)
	return nil
}

// gasLimitFor caches one ccipSend estimate per (chain, dest, payload size) so abigen skips its per-send eth_estimateGas RPC.
func (m *EVMTXGun) gasLimitFor(ctx context.Context, srcSelector, destSelector uint64, evmMsg routerwrapper.ClientEVM2AnyMessage, from common.Address) (uint64, error) {
	key := GasKey{Selector: srcSelector, DestSelector: destSelector, DataLen: len(evmMsg.Data)}
	if v, ok := m.gasLimit.Load(key); ok {
		return v.(uint64), nil
	}
	routerABI, err := routerwrapper.RouterMetaData.GetAbi()
	if err != nil {
		return 0, fmt.Errorf("router abi: %w", err)
	}
	calldata, err := routerABI.Pack("ccipSend", destSelector, evmMsg)
	if err != nil {
		return 0, fmt.Errorf("pack ccipSend: %w", err)
	}
	routerAddr := m.routerAddr[srcSelector]
	est, err := m.evmBackend[srcSelector].EstimateGas(ctx, ethereum.CallMsg{
		From: from,
		To:   &routerAddr,
		Data: calldata,
	})
	if err != nil {
		return 0, fmt.Errorf("estimate gas for selector %d: %w", srcSelector, err)
	}
	gl := est + est/5 // 20% headroom
	m.gasLimit.Store(key, gl)
	return gl, nil
}

// Call implements example gun call, assertions on response bodies should be done here.
func (m *EVMTXGun) Call(_ *wasp.Generator) *wasp.Response {
	if len(m.signerPools) == 0 {
		return &wasp.Response{Error: "no signer pool prepared; call PrepareSignerPools before sending", Failed: true}
	}
	ctx, cancel := context.WithTimeout(context.Background(), sendBudget)
	defer cancel()
	sentTime := time.Now()
	srcSelector, err := m.SelectSourceSelector()
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("failed to select source selector: %w", err).Error(), Failed: true}
	}
	destSelector, err := m.SelectDestSelector(srcSelector)
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("failed to select dest selector: %w", err).Error(), Failed: true}
	}

	dest, err := m.resolveDestLoadInfo(destSelector)
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("failed to resolve destination: %w", err).Error(), Failed: true}
	}

	fields, opts, err := m.selectMessageProfile(srcSelector, dest)
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("failed to select message profile: %w", err).Error(), Failed: true}
	}

	sender := m.userSelector[srcSelector]()
	if pool := m.signerPools[srcSelector]; pool != nil {
		sender = pool.NextUser()
	}
	executorArgsParams, ok := m.executorArgsFor(sender.From)
	if !ok {
		return &wasp.Response{Error: fmt.Sprintf("no executor args for pool sender %s", sender.From), Failed: true}
	}

	b := ccldf.NewDefaultCLDFBundle(m.e)
	m.e.OperationsBundle = b

	c, ok := m.impl[srcSelector]
	if !ok {
		return &wasp.Response{Error: fmt.Sprintf("selector %d was not found in impls", srcSelector), Failed: true}
	}

	chainAsSource, ok := c.(cciptestinterfaces.ChainAsSource)
	if !ok {
		return &wasp.Response{Error: "impl is not ChainAsSource", Failed: true}
	}

	// encoding is decided based on dest
	extraArgs, err := m.buildExtraArgs(srcSelector, dest, opts, executorArgsParams)
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("failed to build extra args: %w", err).Error(), Failed: true}
	}

	srcMessage, err := chainAsSource.BuildChainMessage(ctx, fields, extraArgs)
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("failed to build message: %w", err).Error(), Failed: true}
	}

	if m.fireAndForget {
		return m.sendFAF(ctx, srcSelector, destSelector, srcMessage, sender)
	}

	currentNonce, err := m.claimNonce(srcSelector, sender.From)
	if err != nil {
		return &wasp.Response{Error: err.Error(), Failed: true}
	}

	// WETH fees need msgValue=0; DisableTokenAmountValidation sets msgValue=fee and reverts.
	sentEvent, _, err := chainAsSource.SendChainMessage(ctx, destSelector, srcMessage, evm.SendOptions{
		Nonce:  &currentNonce,
		Sender: sender,
	})
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("failed to send message: %w", err).Error(), Failed: true}
	}

	m.publish(load.SentMessage{SeqNo: uint64(sentEvent.Message.SequenceNumber), MessageID: sentEvent.MessageID, SentTime: sentTime, ChainPair: load.SrcDest{Src: srcSelector, Dest: destSelector}})

	return &wasp.Response{Data: "ok"}
}

// claimNonce claims the next nonce for (chain, sender). Call it only after
// every pre-submit failure point: an unsent nonce gaps the wallet.
func (m *EVMTXGun) claimNonce(srcSelector uint64, from common.Address) (uint64, error) {
	key := NonceKey{Selector: srcSelector, Address: from.String()}
	if err := m.initNonce(key, from); err != nil {
		return 0, err
	}
	v, ok := m.nonce.Load(key)
	if !ok {
		return 0, fmt.Errorf("nonce not initialized for key %+v", key)
	}
	// Atomically claim the next nonce; the subtract-1 result is exclusively ours.
	return atomic.AddUint64(v.(*uint64), 1) - 1, nil
}

// sendFAF submits the tx and records it for receipt polling; it does not wait.
func (m *EVMTXGun) sendFAF(ctx context.Context, srcSelector, destSelector uint64, srcMessage any, sender *bind.TransactOpts) *wasp.Response {
	evmMsg, ok := srcMessage.(routerwrapper.ClientEVM2AnyMessage)
	if !ok {
		return &wasp.Response{Error: "message is not ClientEVM2AnyMessage", Failed: true}
	}
	gasLimit, err := m.gasLimitFor(ctx, srcSelector, destSelector, evmMsg, sender.From)
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("gas limit: %w", err).Error(), Failed: true}
	}
	currentNonce, err := m.claimNonce(srcSelector, sender.From)
	if err != nil {
		return &wasp.Response{Error: err.Error(), Failed: true}
	}
	if !m.beginSend() {
		return &wasp.Response{Error: "gun closed before send", Failed: true}
	}
	defer m.sendWg.Done()
	txOpts := *sender
	txOpts.Context = ctx // abigen does not inherit ctx; bound the submit RPC too
	txOpts.Value = big.NewInt(0)
	txOpts.Nonce = new(big.Int).SetUint64(currentNonce)
	txOpts.GasLimit = gasLimit
	tx, err := m.router[srcSelector].CcipSend(&txOpts, destSelector, evmMsg)
	if err != nil {
		return &wasp.Response{Error: fmt.Errorf("ccip send: %w", err).Error(), Failed: true}
	}
	m.sendPending(pendingTx{
		txHash:       tx.Hash(),
		srcSelector:  srcSelector,
		destSelector: destSelector,
		from:         sender.From,
	})
	return &wasp.Response{Data: tx.Hash().Hex()}
}

// SelectSourceSelectorByRatio selects an element from m.srcSelectors according to the source ratio in the chain_profiles.
func (m *EVMTXGun) SelectSourceSelector() (uint64, error) {
	if m.testConfig == nil {
		return m.srcSelectors[0], nil
	}
	return load.GetSelectorByRatio(
		m.testConfig.ChainsAsSource,
	)
}

// SelectDestSelectorByRatio selects an element from m.destSelectors according to the dest ratio in the chain_profiles.
func (m *EVMTXGun) SelectDestSelector(excludeSelector uint64) (uint64, error) {
	if m.testConfig == nil {
		return m.destSelectors[0], nil
	}
	choices := make([]load.ChainProfileConfig, 0, len(m.testConfig.ChainsAsDest))
	for _, chain := range m.testConfig.ChainsAsDest {
		if chain.Selector != strconv.FormatUint(excludeSelector, 10) {
			choices = append(choices, chain)
		}
	}
	return load.GetSelectorByRatio(choices)
}

// destLoadInfo determines destination routing: receiver and whether to use EVM or AltVM extra-args.
type destLoadInfo struct {
	selector        uint64
	receiver        protocol.UnknownAddress
	hasMockReceiver bool
}

// resolveDestLoadInfo resolves receiver + encoding shape.
func (m *EVMTXGun) resolveDestLoadInfo(destSelector uint64) (destLoadInfo, error) {
	mockReceiverRef, err := m.e.DataStore.Addresses().Get(
		datastore.NewAddressRefKey(
			destSelector,
			datastore.ContractType(mock_receiver_v2.ContractType),
			semver.MustParse(mock_receiver_v2.Deploy.Version()),
			devenvcommon.DefaultReceiverQualifier))
	if err == nil {
		return destLoadInfo{
			selector:        destSelector,
			receiver:        protocol.UnknownAddress(common.HexToAddress(mockReceiverRef.Address).Bytes()),
			hasMockReceiver: true,
		}, nil
	}

	destImpl, ok := m.impl[destSelector]
	if !ok {
		return destLoadInfo{}, fmt.Errorf("destination chain %d not found in impls", destSelector)
	}
	receiver, err := destImpl.GetEOAReceiverAddress()
	if err != nil {
		return destLoadInfo{}, fmt.Errorf("could not get EOA receiver for dest %d: %w", destSelector, err)
	}
	return destLoadInfo{
		selector:        destSelector,
		receiver:        receiver,
		hasMockReceiver: false,
	}, nil
}

// buildExtraArgs picks encoding based on destination shape.
// V3 destinations without mock_receiver use BuildV3ExtraArgs; execution limits come
// from the destination via V3DestinationLoadDefaults when the profile leaves them unset.
func (m *EVMTXGun) buildExtraArgs(srcSelector uint64, dest destLoadInfo, opts cciptestinterfaces.MessageOptions, executorArgsParams any) (cciptestinterfaces.GenericExtraArgs, error) {
	if dest.hasMockReceiver {
		return evm.SerializeEVMExtraArgs(3, opts)
	}

	v3Src, ok := m.impl[srcSelector].(cciptestinterfaces.MessageV3Source)
	if !ok {
		return nil, fmt.Errorf("source chain %d does not implement MessageV3Source", srcSelector)
	}
	v3Dest, ok := m.impl[dest.selector].(cciptestinterfaces.MessageV3Destination)
	if !ok {
		return nil, fmt.Errorf("destination chain %d does not implement MessageV3Destination", dest.selector)
	}

	v3Opts := opts
	if v3Opts.ExecutionGasLimit == 0 {
		if def, ok := m.impl[dest.selector].(cciptestinterfaces.V3DestinationLoadDefaults); ok {
			v3Opts.ExecutionGasLimit = def.V3LoadMessageOptions().ExecutionGasLimit
		}
	}

	// Receiver is in MessageFields; optional extra-args params are passed through to BuildV3ExtraArgs.
	return v3Src.BuildV3ExtraArgs(v3Opts, v3Dest, executorArgsParams, m.tokenReceiverParams, m.tokenArgsParams)
}

// selectMessageProfile builds message options for load sends and applies defaults when no profile is configured.
func (m *EVMTXGun) selectMessageProfile(srcSelector uint64, dest destLoadInfo) (cciptestinterfaces.MessageFields, cciptestinterfaces.MessageOptions, error) {
	receiver := dest.receiver

	wethContract, err := m.e.DataStore.Addresses().Get(
		datastore.NewAddressRefKey(
			srcSelector,
			datastore.ContractType(weth.ContractType),
			semver.MustParse(weth.Deploy.Version()),
			""))
	if err != nil {
		return cciptestinterfaces.MessageFields{}, cciptestinterfaces.MessageOptions{}, fmt.Errorf("could not find WETH address in datastore: %w", err)
	}

	committeeVerifierProxyRef, err := m.e.DataStore.Addresses().Get(
		datastore.NewAddressRefKey(
			srcSelector,
			datastore.ContractType(versioned_verifier_resolver.CommitteeVerifierResolverType),
			versioned_verifier_resolver.Version,
			devenvcommon.DefaultCommitteeVerifierQualifier))
	if err != nil {
		return cciptestinterfaces.MessageFields{}, cciptestinterfaces.MessageOptions{}, fmt.Errorf("could not find committee verifier proxy address in datastore: %w", err)
	}

	// generate a random finality between 0 (chain default finality) and 1 (custom finality)
	finality, err := rand.Int(rand.Reader, big.NewInt(2))
	if err != nil {
		return cciptestinterfaces.MessageFields{}, cciptestinterfaces.MessageOptions{}, fmt.Errorf("failed to generate finality: %w", err)
	}
	if m.testConfig == nil || m.testConfig.Messages == nil {
		return cciptestinterfaces.MessageFields{
				Receiver: receiver,
				Data:     []byte{},
				FeeToken: protocol.UnknownAddress(common.HexToAddress(wethContract.Address).Bytes()),
			}, cciptestinterfaces.MessageOptions{
				FinalityConfig: protocol.Finality(finality.Int64()),
				CCVs: []protocol.CCV{
					{
						CCVAddress: common.HexToAddress(committeeVerifierProxyRef.Address).Bytes(),
						Args:       []byte{},
						ArgsLen:    0,
					},
				},
			},
			nil
	}
	messageProfile, err := load.GetMessageByRatio(m.testConfig.Messages, m.messageProfiles)
	if err != nil {
		return cciptestinterfaces.MessageFields{}, cciptestinterfaces.MessageOptions{}, fmt.Errorf("failed to get message profile: %w", err)
	}
	fields := cciptestinterfaces.MessageFields{
		Receiver: receiver,
		Data:     []byte{},
		FeeToken: protocol.UnknownAddress(common.HexToAddress(wethContract.Address).Bytes()),
	}
	opts := cciptestinterfaces.MessageOptions{
		FinalityConfig: protocol.Finality(messageProfile.Finality),
	}

	if messageProfile.HasData {
		data := make([]byte, load.MessageDataSizeBytes(messageProfile, load.AvgMsgDataSize))
		_, err2 := rand.Read(data)
		if err2 != nil {
			return cciptestinterfaces.MessageFields{}, cciptestinterfaces.MessageOptions{}, fmt.Errorf("failed to generate data: %w", err2)
		}
		fields.Data = data
	}
	if messageProfile.HasToken {
		// token transfers not yet supported in staging, skip for now
		return fields, opts, nil
		// fields.TokenAmount = cciptestinterfaces.TokenAmount{
		// 	Amount:       big.NewInt(1),
		// 	TokenAddress: protocol.UnknownAddress(wethContract.Address),
		// }
	}
	return fields, opts, nil
}

// evmChainBackend is the subset of OnchainClient needed for tx submission and receipt polling.
type evmChainBackend interface {
	bind.ContractBackend
	bind.DeployBackend
}

// pendingTx is a submitted-but-unconfirmed fire-and-forget tx awaiting receipt processing.
type pendingTx struct {
	txHash       common.Hash
	srcSelector  uint64
	destSelector uint64
	from         common.Address
}

func (g *EVMTXGun) receiptWorker() {
	defer g.fafWg.Done()

	for {
		select {
		case <-g.abandonCh:
			return
		case p, ok := <-g.pendingCh:
			if !ok {
				return
			}
			func() {
				defer func() {
					if r := recover(); r != nil {
						// Unknown state: stay pending so the sweep reports it and ReleaseWETH skips the wallet.
						gunLog.Error().Any("panic", r).Str("txHash", p.txHash.Hex()).Msg("receipt worker panicked")
					}
				}()
				g.processReceipt(p, load.FAFPollTimeout)
			}()
		}
	}
}

func (g *EVMTXGun) processReceipt(p pendingTx, pollTimeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), pollTimeout)
	defer cancel()

	backend := g.evmBackend[p.srcSelector]
	onRampFilter := g.onRampFilter[p.srcSelector]

	ticker := time.NewTicker(load.FAFPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-g.abandonCh:
			return
		default:
		}
		receipt, err := backend.TransactionReceipt(ctx, p.txHash)
		if err != nil {
			select {
			case <-ctx.Done():
				// A poll timeout is not settlement: stay pending.
				// The close sweep reports it and ReleaseWETH skips the wallet.
				return
			case <-ticker.C:
				continue
			}
		}

		for _, log := range receipt.Logs {
			if log == nil || len(log.Topics) == 0 || log.Topics[0] != g.ccipSentTopic {
				continue
			}

			event, parseErr := onRampFilter.ParseCCIPMessageSent(*log)
			if parseErr != nil {
				continue
			}

			decodedMsg, decErr := protocol.DecodeMessage(event.EncodedMessage)
			if decErr != nil {
				continue
			}

			sentTime := evm.BlockTime(ctx, backend, receipt.BlockNumber)
			g.deliverPending(p, load.SentMessage{
				SeqNo:     uint64(decodedMsg.SequenceNumber),
				MessageID: event.MessageId,
				SentTime:  sentTime,
				ChainPair: load.SrcDest{Src: p.srcSelector, Dest: p.destSelector},
			})
			return
		}

		// tx mined but no usable CCIPMessageSent event: mark as sent-but-failed
		g.failPending(p, evm.BlockTime(ctx, backend, receipt.BlockNumber))
		return
	}
}

// deliverPending holds closeMu (read) across publish and delete so the close sweep can't double-count.
func (g *EVMTXGun) deliverPending(p pendingTx, msg load.SentMessage) {
	g.closeMu.RLock()
	defer g.closeMu.RUnlock()
	select {
	case <-g.abandonCh:
		// Abandoned: sentMsgCh may be closed and the sweep already reported this entry.
		g.pending.Delete(p.txHash)
		gunLog.Warn().Str("txHash", p.txHash.Hex()).
			Msg("settled after abandon: true record dropped, entry already swept as failed")
		return
	default:
	}
	select {
	case g.sentMsgCh <- msg:
		g.pending.Delete(p.txHash)
		return
	case <-g.shutdownCh:
	}
	// Full buffer at shutdown: the RLock above keeps sentMsgCh open, so flush like the sweep.
	// Note: Stuck consumer loses the record from run totals; could consider use independent counters.
	select {
	case g.sentMsgCh <- msg:
	case <-time.After(sweepFlushBudget):
		gunLog.Warn().Str("txHash", p.txHash.Hex()).
			Msg("settled record dropped: no consumer within flush budget")
	}
	g.pending.Delete(p.txHash)
}

// failPending marks a submission as failed; the tx hash stands in for the message ID.
func (g *EVMTXGun) failPending(p pendingTx, sentTime time.Time) {
	g.deliverPending(p, failedPending(p, sentTime))
}

func failedPending(p pendingTx, sentTime time.Time) load.SentMessage {
	return load.SentMessage{
		SeqNo:     0,
		MessageID: ([32]byte)(p.txHash),
		SentTime:  sentTime,
		ChainPair: load.SrcDest{Src: p.srcSelector, Dest: p.destSelector},
		Failed:    true,
	}
}
