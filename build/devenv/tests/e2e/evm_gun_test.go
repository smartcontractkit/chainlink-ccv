package e2e

import (
	"context"
	"crypto/ecdsa"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-ccv/build/devenv/tests/e2e/load"
)

func newTestEVMTXGun(fireAndForget bool, buf int) *EVMTXGun {
	return &EVMTXGun{
		gunConfig:  gunConfig{fireAndForget: fireAndForget},
		sentMsgCh:  make(chan load.SentMessage, buf),
		pendingCh:  make(chan pendingTx, buf),
		shutdownCh: make(chan struct{}),
		abandonCh:  make(chan struct{}),
	}
}

func TestEVMTXGun_SendBeforeClose(t *testing.T) {
	for _, faf := range []bool{false, true} {
		g := newTestEVMTXGun(faf, load.SentMessageChannelBufferSize)
		g.sendPending(pendingTx{txHash: [32]byte{1}})
		g.publish(load.SentMessage{SeqNo: 1})
		require.Len(t, g.pendingCh, 1)
		require.Len(t, g.sentMsgCh, 1)

		g.CloseSentChannel()
		msg, ok := <-g.SentMessages()
		require.True(t, ok)
		require.Equal(t, uint64(1), msg.SeqNo)
		// No worker drains pendingCh in this test; the close sweep must account for it.
		msg, ok = <-g.SentMessages()
		require.True(t, ok)
		require.True(t, msg.Failed)
		require.Equal(t, [32]byte{1}, msg.MessageID)
		_, ok = <-g.SentMessages()
		require.False(t, ok)
	}
}

func TestEVMTXGun_FullBufferShutdown(t *testing.T) {
	// Regression: the staging mesh test runs the gun with no consumer; teardown must not hang.
	old := sweepFlushBudget
	sweepFlushBudget = 50 * time.Millisecond
	defer func() { sweepFlushBudget = old }()
	for _, faf := range []bool{false, true} {
		g := newTestEVMTXGun(faf, 1)
		g.sendPending(pendingTx{txHash: [32]byte{1}})
		g.publish(load.SentMessage{SeqNo: 1})
		var senders sync.WaitGroup
		for range 8 {
			senders.Go(func() {
				g.sendPending(pendingTx{txHash: [32]byte{2}})
				g.publish(load.SentMessage{SeqNo: 2})
			})
		}
		// Give blocked senders time to park on the full channels.
		time.Sleep(100 * time.Millisecond)

		finished := make(chan struct{})
		go func() {
			defer close(finished)
			g.CloseSentChannel()
		}()
		select {
		case <-finished:
		case <-time.After(10 * time.Second):
			t.Fatal("CloseSentChannel hung with full buffers and no consumer")
		}
		senders.Wait()

		msg, ok := <-g.SentMessages()
		require.True(t, ok)
		require.Equal(t, uint64(1), msg.SeqNo)
		_, ok = <-g.SentMessages()
		require.False(t, ok)
	}
}

func TestEVMTXGun_WorkerPublishDuringShutdown(t *testing.T) {
	// Regression: a worker completing during teardown must still publish.
	g := newTestEVMTXGun(true, 1)
	g.fafWg.Go(func() {
		<-g.shutdownCh // block until teardown begins
		g.deliverPending(pendingTx{txHash: [32]byte{1}}, load.SentMessage{SeqNo: 1})
	})

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		g.CloseSentChannel()
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("CloseSentChannel hung while a worker published during shutdown")
	}

	msg, ok := <-g.SentMessages()
	require.True(t, ok)
	require.Equal(t, uint64(1), msg.SeqNo)
	_, ok = <-g.SentMessages()
	require.False(t, ok)
}

func TestEVMTXGun_DrainBudgetExpires(t *testing.T) {
	old := receiptDrainBudget
	receiptDrainBudget = 50 * time.Millisecond
	defer func() { receiptDrainBudget = old }()
	g := newTestEVMTXGun(true, 1)
	g.fafWg.Go(func() {
		<-g.abandonCh // simulate a receipt fetch stuck past the budget
	})

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		g.CloseSentChannel()
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("CloseSentChannel ignored the drain budget")
	}

	// Late publishes must drop, not panic on the closed channel.
	g.deliverPending(pendingTx{txHash: [32]byte{1}}, load.SentMessage{SeqNo: 1})
	require.Len(t, g.sentMsgCh, 0)
}

func TestEVMTXGun_AbandonedPendingSweptAsFailed(t *testing.T) {
	// Regression: receipts dropped by the abandon path must still count as sent-failed.
	old := receiptDrainBudget
	receiptDrainBudget = 50 * time.Millisecond
	defer func() { receiptDrainBudget = old }()

	g := newTestEVMTXGun(true, load.SentMessageChannelBufferSize)
	g.fafWg.Go(func() {
		<-g.abandonCh // simulate a receipt fetch stuck past the budget
	})
	g.sendPending(pendingTx{txHash: [32]byte{1}, srcSelector: 1, destSelector: 2, from: common.Address{3}})

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		g.CloseSentChannel()
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("CloseSentChannel hung on an abandoned pending tx")
	}

	msg, ok := <-g.SentMessages()
	require.True(t, ok)
	require.True(t, msg.Failed)
	require.Equal(t, [32]byte{1}, msg.MessageID)
	require.Equal(t, load.SrcDest{Src: 1, Dest: 2}, msg.ChainPair)
	// The swept entry stays so ReleaseWETH can skip the unsettled wallet.
	_, swept := g.pending.Load(common.Hash{1})
	require.True(t, swept)
	_, ok = <-g.SentMessages()
	require.False(t, ok)
}

func TestEVMTXGun_SweepFlushesToSlowConsumer(t *testing.T) {
	// Regression: a live-but-behind verifier must still receive swept failures.
	old := sweepFlushBudget
	sweepFlushBudget = 2 * time.Second
	defer func() { sweepFlushBudget = old }()

	g := newTestEVMTXGun(true, 1)
	g.pendingCh = make(chan pendingTx, 10) // sentMsgCh stays tiny; the pending queue must not block the test
	g.publish(load.SentMessage{SeqNo: 1})  // fill the sent buffer
	g.sendPending(pendingTx{txHash: common.Hash{1}})
	g.sendPending(pendingTx{txHash: common.Hash{2}})

	received := make(chan struct{}, 3)
	consumerDone := make(chan struct{})
	go func() {
		defer close(consumerDone)
		for range g.SentMessages() {
			received <- struct{}{}
			time.Sleep(10 * time.Millisecond) // consumer alive but behind
		}
	}()

	g.CloseSentChannel()
	select {
	case <-consumerDone:
	case <-time.After(10 * time.Second):
		t.Fatal("sweep never finished flushing to the slow consumer")
	}
	require.Len(t, received, 3) // prefilled send + two swept failures
}

func TestEVMTXGun_SweepDropsAfterFlushBudget(t *testing.T) {
	// Regression: with no consumer, the sweep must give up within the budget and keep entries for ReleaseWETH.
	old := sweepFlushBudget
	sweepFlushBudget = 50 * time.Millisecond
	defer func() { sweepFlushBudget = old }()

	g := newTestEVMTXGun(true, 1)
	g.publish(load.SentMessage{SeqNo: 1}) // fill the buffer; nobody drains it
	g.pending.Store(common.Hash{1}, pendingTx{txHash: common.Hash{1}})
	g.pending.Store(common.Hash{2}, pendingTx{txHash: common.Hash{2}})

	finished := make(chan struct{})
	go func() {
		defer close(finished)
		g.CloseSentChannel()
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("sweep ignored the flush budget")
	}

	require.Len(t, g.sentMsgCh, 1) // only the prefilled message
	_, swept := g.pending.Load(common.Hash{1})
	require.True(t, swept)
	_, swept = g.pending.Load(common.Hash{2})
	require.True(t, swept)
}

// stubBackend blocks receipt fetches until ctx ends; other methods stay nil from the embedded interface.
type stubBackend struct {
	evmChainBackend
}

func (stubBackend) TransactionReceipt(ctx context.Context, _ common.Hash) (*types.Receipt, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestEVMTXGun_ReceiptTimeoutLeavesPending(t *testing.T) {
	// Regression: a receipt timeout is not settlement; the tx must stay pending for the sweep and ReleaseWETH.
	old := fafPollTimeout
	fafPollTimeout = 50 * time.Millisecond
	defer func() { fafPollTimeout = old }()

	g := newTestEVMTXGun(true, load.SentMessageChannelBufferSize)
	g.evmBackend = map[uint64]evmChainBackend{1: stubBackend{}}
	p := pendingTx{txHash: common.Hash{1}, srcSelector: 1, destSelector: 2, from: common.Address{3}}
	g.pending.Store(p.txHash, p)

	g.processReceipt(p)

	_, still := g.pending.Load(p.txHash)
	require.True(t, still, "timed-out tx must stay pending")
	require.Len(t, g.sentMsgCh, 0, "timeout must not publish; the close sweep reports it")
}

// panicBackend panics on every receipt fetch; other methods stay nil from the embedded interface.
type panicBackend struct{ evmChainBackend }

func (panicBackend) TransactionReceipt(context.Context, common.Hash) (*types.Receipt, error) {
	panic("stub: receipt fetch panics")
}

func TestEVMTXGun_ReceiptPanicLeavesPending(t *testing.T) {
	// Regression: a panic is unknown state; the tx must stay pending for the sweep and ReleaseWETH.
	g := newTestEVMTXGun(true, load.SentMessageChannelBufferSize)
	g.evmBackend = map[uint64]evmChainBackend{1: panicBackend{}}
	p := pendingTx{txHash: common.Hash{1}, srcSelector: 1, destSelector: 2, from: common.Address{3}}

	g.fafWg.Add(1) // mirror the production worker start so Done stays balanced
	g.sendPending(p)
	close(g.pendingCh)
	g.receiptWorker() // drains the queue, then exits on the closed channel

	_, still := g.pending.Load(p.txHash)
	require.True(t, still, "panicked tx must stay pending")
	require.Len(t, g.sentMsgCh, 0, "panic must not publish; the close sweep reports it")
}

func TestEVMTXGun_SendAfterClose(t *testing.T) {
	for _, faf := range []bool{false, true} {
		g := newTestEVMTXGun(faf, load.SentMessageChannelBufferSize)
		g.CloseSentChannel()
		// Straggler publishes after close must be dropped...
		g.sendPending(pendingTx{txHash: [32]byte{1}})
		g.publish(load.SentMessage{SeqNo: 1})
		require.Len(t, g.sentMsgCh, 0)
		// ...but a tx that landed after close stays pending so ReleaseWETH skips its wallet.
		_, stored := g.pending.Load(common.Hash{1})
		require.True(t, stored)

		g.CloseSentChannel() // idempotent
	}
}

func TestEVMTXGun_ConcurrentSendAndClose(t *testing.T) {
	for _, faf := range []bool{false, true} {
		g := newTestEVMTXGun(faf, load.SentMessageChannelBufferSize)
		var wg sync.WaitGroup
		go g.CloseSentChannel() // close first: maximize the race with senders
		for range 200 {
			wg.Go(func() {
				g.sendPending(pendingTx{txHash: [32]byte{2}})
			})
			wg.Go(func() {
				g.publish(load.SentMessage{SeqNo: 2})
			})
		}
		wg.Wait()
		g.CloseSentChannel()
	}
}

func TestEVMTXGun_CallFailsFastWithoutPrepareSignerPools(t *testing.T) {
	// Regression: keys set but pools unprepared must fail fast, not fall back to the deployer.
	g := &EVMTXGun{signerKeys: make([]*ecdsa.PrivateKey, 2)}

	resp := g.Call(nil)
	require.True(t, resp.Failed)
	require.Contains(t, resp.Error, "PrepareSignerPools")
}

func TestEVMTXGun_ReleaseWETHSkipsUnsettledSenders(t *testing.T) {
	// Regression: unwrapping a wallet with an unsettled tx would revert that tx's fee payment.
	f := &fakeWETH{balances: map[common.Address]*big.Int{
		{1}: big.NewInt(1e18),
		{2}: big.NewInt(1e18),
	}}
	pool := &evmSignerPool{
		users:   []*bind.TransactOpts{addr(1), addr(2)},
		weth:    f,
		confirm: func(*types.Transaction) (uint64, error) { return 1, nil },
	}
	g := &EVMTXGun{signerPools: map[uint64]*evmSignerPool{1: pool}}
	g.pending.Store(common.Hash{1}, pendingTx{txHash: common.Hash{1}, from: common.Address{1}})

	require.NoError(t, g.ReleaseWETH(context.Background()))
	require.Equal(t, []common.Address{{2}}, f.withdraw)
}

func TestEVMSignerPool_RoundRobin(t *testing.T) {
	pool, err := newEVMSignerPool(testSignerKeys(t, 3), big.NewInt(1))
	require.NoError(t, err)

	seen := make(map[common.Address]int, 3)
	order := make([]common.Address, 0, 6)
	for range 6 {
		addr := pool.NextUser().From
		seen[addr]++
		order = append(order, addr)
	}
	require.Len(t, seen, 3)
	for _, count := range seen {
		require.Equal(t, 2, count)
	}
	// Cyclic order: the 4th pick repeats the 1st.
	require.Equal(t, order[0], order[3])
}

func TestEVMSignerPool_SizeBounds(t *testing.T) {
	for _, n := range []int{0, 1} {
		_, err := newEVMSignerPool(testSignerKeys(t, n), big.NewInt(1))
		require.Error(t, err, "pool size %d must be rejected", n)
	}
	_, err := newEVMSignerPool(testSignerKeys(t, 2), big.NewInt(1))
	require.NoError(t, err)
}

func TestLoadTestSignerKeys(t *testing.T) {
	keyHexes := []string{
		"0x1111111111111111111111111111111111111111111111111111111111111111",
		"2222222222222222222222222222222222222222222222222222222222222222",
	}
	t.Run("unset returns nil", func(t *testing.T) {
		t.Setenv(signerKeysEnvVar, "") // force unset: a developer shell may export the var
		keys, err := loadTestSignerKeys()
		require.NoError(t, err)
		require.Nil(t, keys)
	})
	t.Run("parses csv with 0x prefix and spaces", func(t *testing.T) {
		t.Setenv(signerKeysEnvVar, keyHexes[0]+", "+keyHexes[1])
		keys, err := loadTestSignerKeys()
		require.NoError(t, err)
		require.Len(t, keys, 2)
		want, err := crypto.HexToECDSA(strings.TrimPrefix(keyHexes[0], "0x"))
		require.NoError(t, err)
		require.Equal(t, crypto.PubkeyToAddress(want.PublicKey), crypto.PubkeyToAddress(keys[0].PublicKey))
	})
	t.Run("rejects duplicates", func(t *testing.T) {
		t.Setenv(signerKeysEnvVar, keyHexes[0]+","+keyHexes[0])
		_, err := loadTestSignerKeys()
		require.ErrorContains(t, err, "duplicates")
	})
	t.Run("rejects malformed key", func(t *testing.T) {
		t.Setenv(signerKeysEnvVar, keyHexes[0]+",zz")
		_, err := loadTestSignerKeys()
		require.ErrorContains(t, err, "parse")
	})
}

// testSignerKeys builds n throwaway keys for pool construction tests.
func testSignerKeys(t *testing.T, n int) []*ecdsa.PrivateKey {
	keys := make([]*ecdsa.PrivateKey, n)
	for i := range keys {
		key, err := crypto.GenerateKey()
		require.NoError(t, err)
		keys[i] = key
	}
	return keys
}

func TestEVMTXGun_ExecutorArgsFor(t *testing.T) {
	walletA := common.HexToAddress("0xa")
	walletB := common.HexToAddress("0xb")
	fixed := "fixed-params"
	overrides := map[common.Address]any{walletA: "args-a"}

	gun := &EVMTXGun{gunConfig: gunConfig{executorArgsParams: fixed}}

	args, ok := gun.executorArgsFor(walletA)
	require.True(t, ok)
	require.Equal(t, fixed, args)

	gun.SetExecutorArgsForSenders(overrides)
	args, ok = gun.executorArgsFor(walletA)
	require.True(t, ok)
	require.Equal(t, "args-a", args)

	_, ok = gun.executorArgsFor(walletB)
	require.False(t, ok)
}
