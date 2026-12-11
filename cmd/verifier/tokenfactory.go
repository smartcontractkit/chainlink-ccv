package verifier

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/smartcontractkit/chainlink-common/pkg/sqlutil"

	"github.com/smartcontractkit/chainlink-ccv/bootstrap"
	"github.com/smartcontractkit/chainlink-ccv/common/health"
	"github.com/smartcontractkit/chainlink-ccv/integration/pkg/cursechecker"
	"github.com/smartcontractkit/chainlink-ccv/integration/pkg/heartbeatclient"
	"github.com/smartcontractkit/chainlink-ccv/pkg/chainaccess"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	verifier "github.com/smartcontractkit/chainlink-ccv/verifier/pkg"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/admin"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/chainstatus"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/monitoring"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/storage"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/token"
	tokenapi "github.com/smartcontractkit/chainlink-ccv/verifier/pkg/token/api"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/token/cctp"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/token/lombard"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/vsecrets"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
)

// tokenVerifierFactory is a ServiceFactory implementation that creates a token verifier service.
type tokenVerifierFactory struct {
	bootstrap.ServiceFactory

	coordinators   []*verifier.Coordinator
	httpServer     *http.Server
	adminStop      func()
	lggr           logger.Logger
	healthRecorder *health.MetricsRecorder
}

var _ bootstrap.ServiceFactoryValidator = (*tokenVerifierFactory)(nil)

// validateTokenJobSpec decodes and validates a token verifier app config. It is
// the single decode path shared by Start and Validate, so CI validation and the
// service agree on what a valid config is.
func validateTokenJobSpec(spec bootstrap.JobSpec) (token.Config, error) {
	var cfg token.Config
	if err := spec.GetAppConfig(&cfg); err != nil {
		return token.Config{}, fmt.Errorf("unable to decode app config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return token.Config{}, fmt.Errorf("invalid token verifier config: %w", err)
	}
	return cfg, nil
}

// Validate implements [bootstrap.ServiceFactoryValidator]: it decodes and
// validates an app config without starting services or allocating runtime
// resources. The bootstrap lifecycle calls it before replacing a running job, so
// a bad config is rejected without stopping the current one, and `validate-config`
// reuses it in CI.
func (tvf *tokenVerifierFactory) Validate(spec bootstrap.JobSpec) error {
	cfg, err := validateTokenJobSpec(spec)
	if err != nil {
		return err
	}
	return validateCCTPDomains(cfg)
}

// NewTokenVerifierServiceFactory creates a new ServiceFactory for the token verifier service.
// The factory loads the verifier secrets file itself in Start, so each chain-family binary's
// main.go stays free of secrets-loading boilerplate.
func NewTokenVerifierServiceFactory() bootstrap.ServiceFactory {
	return &tokenVerifierFactory{}
}

// Stop tries to stop all services gracefully.
func (tvf *tokenVerifierFactory) Stop(_ context.Context) error {
	var errs []error
	if tvf.healthRecorder != nil {
		errs = append(errs, tvf.healthRecorder.Close())
		tvf.healthRecorder = nil
	}
	if tvf.adminStop != nil {
		tvf.adminStop()
		tvf.adminStop = nil
	}
	if tvf.httpServer != nil {
		// Graceful shutdown
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer shutdownCancel()

		if err := tvf.httpServer.Shutdown(shutdownCtx); err != nil {
			tvf.lggr.Errorw("HTTP server shutdown error", "error", err)
			errs = append(errs, fmt.Errorf("HTTP server shutdown error: %w", err))
		}
	}

	if tvf.coordinators != nil {
		for _, coordinator := range tvf.coordinators {
			if err := coordinator.Close(); err != nil {
				tvf.lggr.Errorw("Coordinator shutdown error", "error", err)
				errs = append(errs, fmt.Errorf("coordinator shutdown error: %w", err))
			}
		}
	}

	tvf.lggr.Infow("Token verifier service stopped gracefully")
	return errors.Join(errs...)
}

// Start starts the service with the parsed config received from the bootstrapper.
func (tvf *tokenVerifierFactory) Start(ctx context.Context, spec bootstrap.JobSpec, deps bootstrap.ServiceDeps) error {
	appConfig, err := validateTokenJobSpec(spec)
	if err != nil {
		return err
	}

	tvf.lggr = deps.Logger
	verifierMonitoring, err := monitoring.InitMonitoring("token_verifier")
	if err != nil {
		return fmt.Errorf("failed to init monitoring: %w", err)
	}

	if appConfig.PyroscopeURL != "" {
		_, err = StartPyroscope(tvf.lggr, appConfig.PyroscopeURL, "tokenVerifier")
		if err != nil {
			return fmt.Errorf("failed to start pyroscope: %v", err)
		}
	}

	protocol.InitChainSelectorCache()

	cfg := appConfig

	// Skipped chains/verifiers degrade the service on /health, which names each one.
	// The factory fails below when none is usable.
	startupSkips := health.NewStartupSkips("verifier.StartupSkips")

	// On-ramp addresses are the application-owned source-chain set. RPC connection and tuning
	// details are supplied independently by each chain family's local config. Chains are built
	// concurrently with a per-chain timeout: accessor construction dials the chain, so a slow
	// (not failing) RPC must not serialize away the shared startup budget.
	chainSelectors := chainaccess.Infos[string](cfg.OnRampAddresses).GetAllChainSelectors()
	sourceReaders := make(map[protocol.ChainSelector]chainaccess.SourceReader)
	accessors := make(map[protocol.ChainSelector]chainaccess.Accessor)
	var accessorsMu sync.Mutex
	var wg sync.WaitGroup
	for _, selector := range chainSelectors {
		wg.Go(func() {
			chainCtx, cancel := context.WithTimeout(ctx, accessorBuildTimeout)
			defer cancel()
			//nolint:noeagerio // accessor construction dials the chain; it runs concurrently per chain with a bounded ctx, and failures are skipped, not fatal
			accessor, err := deps.Registry.GetAccessor(chainCtx, selector)
			if err != nil {
				tvf.lggr.Errorw("Skipping chain, failed to get accessor for chain selector", "error", err, "chainSelector", selector)
				startupSkips.SkipChain(selector, err)
				verifierMonitoring.RecordChainHealthy(ctx, selector, false)
				return
			}
			reader, err := accessor.SourceReader()
			accessorsMu.Lock()
			accessors[selector] = accessor
			accessorsMu.Unlock()
			if err != nil {
				tvf.lggr.Warnw("Skipping chain, source reader not available", "chainSelector", selector, "error", err)
				startupSkips.SkipChain(selector, err)
				verifierMonitoring.RecordChainHealthy(ctx, selector, false)
				return
			}
			attachCriticalSourceInvariantCallback(reader, selector, verifierMonitoring)
			verifierMonitoring.RecordChainHealthy(ctx, selector, true)
			accessorsMu.Lock()
			sourceReaders[selector] = reader
			accessorsMu.Unlock()
			tvf.lggr.Infow("Created source reader for chain", "chainSelector", selector)
		})
	}
	wg.Wait()

	// Load the verifier secrets file (only [db].url is used by the token verifier); an absent file
	// is fine and falls back to CL_DATABASE_URL.
	secrets, err := vsecrets.LoadFromEnv(vsecrets.TokenVerifierSecretsPathEnv, vsecrets.DefaultTokenVerifierSecretsPath)
	if err != nil {
		return fmt.Errorf("failed to load verifier secrets: %w", err)
	}

	//nolint:noeagerio // the service's own DB is a hard dependency: connect + migrate fail fast (bounded by the startup ctx) and JD/local restarts retry
	db, err := ConnectToPostgresDB(ctx, tvf.lggr, secrets)
	if err != nil {
		return fmt.Errorf("failed to connect to Postgres database: %w", err)
	}

	chainInspectors := make(map[protocol.ChainSelector]chainaccess.ChainInspector)
	for selector, accessor := range accessors {
		if inspector, ok := accessor.(chainaccess.ChainInspector); ok {
			chainInspectors[selector] = inspector
		}
	}
	// The admin console serves in-process when its config file is present; it shares
	// this verifier's application database and secrets. The token verifier has no
	// aggregator of its own, so freshness checks need aggregator_address in the file.
	tvf.adminStop, err = startAdminConsole(tvf.lggr, spec, db, secrets, "", false, admin.NewChainInspectionSource(chainSelectors, chainInspectors))
	if err != nil {
		return fmt.Errorf("failed to start admin console: %w", err)
	}

	postgresStorage := storage.NewPostgres(db, tvf.lggr)
	// Wrap storage with monitoring decorator to track query durations
	monitoredStorage := storage.NewMonitoredStorage(postgresStorage, verifierMonitoring.Metrics())

	// save the coordinators so that they can be shutdown later on.
	chainStatusStore := chainstatus.NewPostgresChainStatusStore(db, tvf.lggr)
	tvf.coordinators = make([]*verifier.Coordinator, 0, len(cfg.TokenVerifiers))
	for _, verifierConfig := range cfg.TokenVerifiers {
		chainStatusManager := chainstatus.NewPostgresChainStatusManager(chainStatusStore, verifierConfig.VerifierID)
		// Wrap chain status manager with monitoring decorator to track query durations
		monitoredChainStatusManager := chainstatus.NewMonitoredChainStatusManager(chainStatusManager, verifierMonitoring.Metrics())

		messageTracker := monitoring.NewMessageLatencyTracker(
			tvf.lggr,
			verifierConfig.VerifierID,
			verifierMonitoring,
		)

		var coordinator *verifier.Coordinator
		var createErr error
		switch {
		case verifierConfig.IsLombard():
			coordinator, createErr = createLombardCoordinator(
				ctx,
				verifierConfig.VerifierID,
				verifierConfig.LombardConfig,
				cfg.DisableFinalityCheckers,
				cfg.SourceReaderStalenessThreshold,
				tvf.lggr,
				sourceReaders,
				storage.NewCCVWriter(
					tvf.lggr,
					verifierConfig.LombardConfig.ParsedVerifierResolvers,
					monitoredStorage,
				),
				messageTracker,
				verifierMonitoring,
				monitoredChainStatusManager,
				db,
			)
		case verifierConfig.IsCCTP():
			cctpCodecs, codecErr := cctpCodecsFor(accessors, verifierConfig.CCTPConfig)
			if codecErr != nil {
				tvf.lggr.Errorw("Skipping verifier, failed to build CCTP codecs", "verifierID", verifierConfig.VerifierID, "error", codecErr)
				startupSkips.Skip(fmt.Sprintf("Verifier[%s]", verifierConfig.VerifierID), codecErr)
				continue
			}
			coordinator, createErr = createCCTPCoordinator(
				ctx,
				verifierConfig.VerifierID,
				verifierConfig.CCTPConfig,
				cfg.DisableFinalityCheckers,
				cfg.SourceReaderStalenessThreshold,
				tvf.lggr,
				sourceReaders,
				cctpCodecs,
				storage.NewCCVWriter(
					tvf.lggr,
					verifierConfig.CCTPConfig.ParsedVerifierResolvers,
					monitoredStorage,
				),
				messageTracker,
				verifierMonitoring,
				monitoredChainStatusManager,
				db,
			)
		default:
			// Unknown type is a deterministic config error, not a transient
			// failure: fail fast rather than silently skipping the verifier.
			return fmt.Errorf("unknown verifier type %q for verifier %s", verifierConfig.Type, verifierConfig.VerifierID)
		}
		// A failure to stand up one verifier must not stop the remaining
		// verifiers. Log, skip, and record for /health; only reject the whole
		// service when no verifier is usable.
		if createErr != nil {
			tvf.lggr.Errorw("Skipping verifier, failed to create verification coordinator",
				"verifierID", verifierConfig.VerifierID, "type", verifierConfig.Type, "error", createErr)
			startupSkips.Skip(fmt.Sprintf("Verifier[%s]", verifierConfig.VerifierID), createErr)
			continue
		}

		if err := coordinator.Start(ctx); err != nil {
			tvf.lggr.Errorw("Skipping verifier, failed to start verification coordinator",
				"verifierID", verifierConfig.VerifierID, "type", verifierConfig.Type, "error", err)
			startupSkips.Skip(fmt.Sprintf("Verifier[%s]", verifierConfig.VerifierID), err)
			// The coordinator may have partially started subcomponents (batcher,
			// processors, source readers) before failing: close it so the skip
			// does not leak them for the life of the process.
			if closeErr := coordinator.Close(); closeErr != nil {
				tvf.lggr.Warnw("Failed to close skipped verification coordinator",
					"verifierID", verifierConfig.VerifierID, "error", closeErr)
			}
			continue
		}
		tvf.coordinators = append(tvf.coordinators, coordinator)
	}
	if len(cfg.TokenVerifiers) > 0 && len(tvf.coordinators) == 0 {
		return fmt.Errorf("failed to start any token verifier across %d configured", len(cfg.TokenVerifiers))
	}

	healthReporters := make([]protocol.HealthReporter, 0, len(tvf.coordinators)+1)
	for _, coordinator := range tvf.coordinators {
		healthReporters = append(healthReporters, coordinator)
	}
	healthReporters = append(healthReporters, startupSkips)
	ginRouter, healthManager := tokenapi.NewHTTPAPI(
		tvf.lggr, storage.NewCCVReader(postgresStorage), healthReporters, verifierMonitoring, deps.ApplicationReady,
	)
	verifierMonitoring.RecordServiceStarted(ctx)

	recorder, err := health.NewMetricsRecorder(tvf.lggr, healthManager)
	if err != nil {
		return fmt.Errorf("failed to create health metrics recorder: %w", err)
	}
	if err := recorder.Start(ctx); err != nil {
		return fmt.Errorf("failed to start health metrics recorder: %w", err)
	}
	tvf.healthRecorder = recorder

	// Start HTTP server with Gin router
	tvf.httpServer = &http.Server{
		Addr:         ":8100",
		Handler:      ginRouter,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
	}
	go func() {
		tvf.lggr.Infow("🌐 HTTP API server starting", "port", "8100")
		if err := tvf.httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// TODO: how to register an error with the bootstrapper?
			tvf.lggr.Errorw("HTTP server error", "error", err)
		}
	}()

	tvf.lggr.Infow("🎯 Verifier service fully started and ready!")

	return nil
}

func (tvf *tokenVerifierFactory) MetricViews() []sdkmetric.View {
	return monitoring.MetricViews()
}

// cctpCodecsFor gets CCTP codecs for source chains in verifier_addresses.
// The CCV writer gets the source and destination verifier addresses from verifier_resolver_addresses.
// A source chain with no accessor or codec fails the verifier at startup.
func cctpCodecsFor(
	accessors map[protocol.ChainSelector]chainaccess.Accessor,
	cctpConfig *cctp.CCTPConfig,
) (map[protocol.ChainSelector]chainaccess.CCTPCodec, error) {
	cctpCodecs := make(map[protocol.ChainSelector]chainaccess.CCTPCodec, len(cctpConfig.ParsedVerifiers))
	for selector := range cctpConfig.ParsedVerifiers {
		accessor, ok := accessors[selector]
		if !ok {
			return nil, fmt.Errorf("no accessor resolved for CCTP source chain selector %d", selector)
		}
		codec, err := accessor.CCTPCodec()
		if err != nil {
			return nil, fmt.Errorf("no CCTP chain codec for source chain selector %d: %w", selector, err)
		}
		if codec == nil {
			return nil, fmt.Errorf("no CCTP chain codec for source chain selector %d", selector)
		}
		cctpCodecs[selector] = codec
	}
	return cctpCodecs, nil
}

func createCCTPCoordinator(
	ctx context.Context,
	verifierID string,
	cctpConfig *cctp.CCTPConfig,
	disableFinalityCheckers []string,
	stalenessThreshold time.Duration,
	lggr logger.Logger,
	sourceReaders map[protocol.ChainSelector]chainaccess.SourceReader,
	cctpCodecs map[protocol.ChainSelector]chainaccess.CCTPCodec,
	ccvStorage protocol.CCVNodeDataWriter,
	messageTracker verifier.MessageLatencyTracker,
	verifierMonitoring verifier.Monitoring,
	chainStatusManager protocol.ChainStatusManager,
	db sqlutil.DataSource,
) (*verifier.Coordinator, error) {
	cctpSourceConfigs := createSourceConfigs(cctpConfig.ParsedVerifierResolvers, disableFinalityCheckers, stalenessThreshold)

	attestationService, err := cctp.NewAttestationService(lggr, verifierMonitoring, *cctpConfig, cctpCodecs)
	if err != nil {
		lggr.Errorw("Failed to create CCTP attestation service", "error", err)
		return nil, fmt.Errorf("failed to create CCTP attestation service: %w", err)
	}

	coordinator, err := verifier.NewCoordinator(
		lggr,
		cctp.NewVerifier(lggr, verifierMonitoring, verifierID, attestationService, *cctpConfig),
		sourceReaders,
		ccvStorage,
		verifier.CoordinatorConfig{
			VerifierID:          verifierID,
			SourceConfigs:       cctpSourceConfigs,
			StorageBatchSize:    50,
			StorageBatchTimeout: 100 * time.Millisecond,
			// In this case it's a database so we can do more aggressive retries
			StorageRetryDelay: 500 * time.Millisecond,
			CursePollInterval: cursechecker.DEFAULT_POLL_INTERVAL,
			// How often buffered chain statuses are written. A disabled status is written immediately.
			ChainStatusFlushInterval:  chainstatus.DefaultFlushInterval,
			ChainStatusFlushThreshold: chainstatus.DefaultFlushThreshold,
		},
		messageTracker,
		verifierMonitoring,
		chainStatusManager,
		heartbeatclient.NewNoopHeartbeatClient(),
		nil,
		db,
		verifier.WithSourceRecovery(),
		verifier.WithDedupKeyColumn(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create verification coordinator for cctp: %w", err)
	}
	return coordinator, nil
}

func createLombardCoordinator(
	_ context.Context,
	verifierID string,
	lombardConfig *lombard.LombardConfig,
	disableFinalityCheckers []string,
	stalenessThreshold time.Duration,
	lggr logger.Logger,
	sourceReaders map[protocol.ChainSelector]chainaccess.SourceReader,
	ccvStorage protocol.CCVNodeDataWriter,
	messageTracker verifier.MessageLatencyTracker,
	verifierMonitoring verifier.Monitoring,
	chainStatusManager protocol.ChainStatusManager,
	db sqlutil.DataSource,
) (*verifier.Coordinator, error) {
	sourceConfigs := createSourceConfigs(lombardConfig.ParsedVerifierResolvers, disableFinalityCheckers, stalenessThreshold)
	attestationService, err := lombard.NewAttestationService(lggr, verifierMonitoring, *lombardConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create Lombard attestation service: %w", err)
	}

	lombardVerifier, err := lombard.NewVerifier(lggr, verifierMonitoring, verifierID, *lombardConfig, attestationService)
	if err != nil {
		return nil, fmt.Errorf("failed to create Lombard verifier: %w", err)
	}

	coordinator, err := verifier.NewCoordinator(
		lggr,
		lombardVerifier,
		sourceReaders,
		ccvStorage,
		verifier.CoordinatorConfig{
			VerifierID:          verifierID,
			SourceConfigs:       sourceConfigs,
			StorageBatchSize:    50,
			StorageBatchTimeout: 100 * time.Millisecond,
			// In this case it's a database so we can do more aggressive retries
			StorageRetryDelay: 500 * time.Millisecond,
			CursePollInterval: cursechecker.DEFAULT_POLL_INTERVAL,
			// How often buffered chain statuses are written. A disabled status is written immediately.
			ChainStatusFlushInterval:  chainstatus.DefaultFlushInterval,
			ChainStatusFlushThreshold: chainstatus.DefaultFlushThreshold,
		},
		messageTracker,
		verifierMonitoring,
		chainStatusManager,
		heartbeatclient.NewNoopHeartbeatClient(),
		nil,
		db,
		verifier.WithSourceRecovery(),
		verifier.WithDedupKeyColumn(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create verification coordinator for lombard: %w", err)
	}

	return coordinator, nil
}

func createSourceConfigs(
	verifiers map[protocol.ChainSelector]protocol.UnknownAddress,
	disableFinalityCheckers []string,
	stalenessThreshold time.Duration,
) map[protocol.ChainSelector]verifier.SourceConfig {
	sourceConfigs := make(map[protocol.ChainSelector]verifier.SourceConfig)
	for selector, address := range verifiers {
		strSelector := strconv.FormatUint(uint64(selector), 10)
		sourceConfigs[selector] = verifier.SourceConfig{
			VerifierAddress:        address,
			DefaultExecutorAddress: nil,
			PollInterval:           verifier.SourceReaderPollInterval,
			StalenessThreshold:     stalenessThreshold,
			ChainSelector:          selector,
			DisableFinalityChecker: slices.Contains(disableFinalityCheckers, strSelector),
		}
	}
	return sourceConfigs
}
