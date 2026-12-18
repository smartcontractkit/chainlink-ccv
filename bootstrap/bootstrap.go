package bootstrap

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/grafana/pyroscope-go"
	"github.com/jmoiron/sqlx"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	pb "github.com/smartcontractkit/chainlink-protos/orchestrator/feedsmanager"

	dbpkg "github.com/smartcontractkit/chainlink-ccv/bootstrap/db"
	"github.com/smartcontractkit/chainlink-ccv/bootstrap/keys"
	"github.com/smartcontractkit/chainlink-ccv/common/health"
	jdclient "github.com/smartcontractkit/chainlink-ccv/common/jd/client"
	"github.com/smartcontractkit/chainlink-ccv/common/jd/lifecycle"
	jobstore "github.com/smartcontractkit/chainlink-ccv/common/jd/store"
	"github.com/smartcontractkit/chainlink-ccv/common/monitoring"
	"github.com/smartcontractkit/chainlink-ccv/common/monitoring/logging"
	"github.com/smartcontractkit/chainlink-ccv/pkg/chainaccess"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	"github.com/smartcontractkit/chainlink-common/keystore"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
)

const (
	ConfigPathEnv     = "BOOTSTRAPPER_CONFIG_PATH"
	DefaultConfigPath = "/etc/config.toml"

	// SecretsPathEnv names the env var pointing at the bootstrap secrets file, which carries the
	// credential-bearing [db] and [keystore] sections. The default is namespaced
	// under /etc/bootstrap/ to avoid the /etc/config.toml collision that DefaultConfigPath suffers.
	SecretsPathEnv     = "BOOTSTRAPPER_SECRETS_PATH"
	DefaultSecretsPath = "/etc/bootstrap/secrets.toml" //nolint:gosec // G101: this is a file path, not a credential

	defaultStartupTimeout  = 2 * time.Minute
	defaultShutdownTimeout = 10 * time.Second

	// localConfigPollInterval is how often the local-mode watcher checks for a not-yet-present app
	// config file (see startLocal). There is no wait timeout: in a live deployment the operator may
	// provision the config an arbitrary amount of time after the node starts, so the watcher polls until
	// the file appears or the process is stopped.
	localConfigPollInterval = 2 * time.Second
)

// AppConfigMode is how the bootstrapper loads application config. It is operator-provided via the
// top-level app_config_mode key in the bootstrap config.toml (see NonSecretConfig)
// so switching a service between JD and local is a config change, not an image rebuild. It drives
// both config validation (see Config.validate) and startup routing (see Start).
type AppConfigMode string

const (
	// AppConfigModeJD loads the app config from a Job Distributor and runs the full job lifecycle.
	// This is the default when app_config_mode is unset.
	AppConfigModeJD AppConfigMode = "jd_app_config"
	// AppConfigModeLocal reads the app config from a local file (local_app_config_path) with no JD.
	// A keystore bootstrap config is optional and, when present, initializes a keystore so the
	// service can sign — Postgres-backed via [db]+[keystore].password, or KMS-backed via
	// [keystore].backend = "kms"; a service that needs no keystore (i.e. the token verifier) omits it.
	AppConfigModeLocal AppConfigMode = "local_app_config"
)

// ServiceDeps are the dependencies passed to the services started by the bootstrapper.
type ServiceDeps struct {
	// Logger is a logger that can be used by the service.
	Logger logger.Logger

	// Keystore is an initialized keystore that can be used by the service.
	Keystore keystore.Keystore

	// Registry for chainaccess.Accessor objects.
	Registry chainaccess.Registry

	// HealthReporters are bootstrap-owned components the service registers on its /health, such
	// as the JD node registration, which is degraded while JD has not taken the chain configs.
	HealthReporters []protocol.HealthReporter
}

// ServiceFactory is an interface implemented by the application that seeks to be bootstrapped.
type ServiceFactory interface {
	// Start starts the service with the parsed config received from JD.
	Start(ctx context.Context, spec JobSpec, deps ServiceDeps) error
	// Stop stops the service.
	Stop(ctx context.Context) error
	// MetricViews are OpenTelemetry histogram views used when initializing Beholder.
	MetricViews() []sdkmetric.View
}

// ServiceFactoryValidator is an optional extension for factories that can validate a parsed job
// spec without starting services or allocating runtime resources.
type ServiceFactoryValidator interface {
	// Validate checks the parsed job spec without side effects.
	Validate(spec JobSpec) error
}

// A runner adapts a [ServiceFactory] to the [lifecycle.JobRunner] interface.
type runner struct {
	lggr             logger.Logger
	fac              ServiceFactory
	deps             ServiceDeps
	accCloser        *AccessorCloserRegistry
	applicationReady *atomic.Bool
}

var (
	_ lifecycle.JobRunner           = (*runner)(nil)
	_ lifecycle.ValidatingJobRunner = (*runner)(nil)
)

func parseJobSpec(ctx context.Context, config string) (JobSpec, error) {
	if err := ctx.Err(); err != nil {
		return JobSpec{}, fmt.Errorf("bootstrap: %w", err)
	}

	var spec JobSpec
	if _, err := toml.Decode(config, &spec); err != nil {
		return JobSpec{}, fmt.Errorf("bootstrap: failed to parse config: %w", err)
	}
	return spec, nil
}

// ValidateJob implements [lifecycle.ValidatingJobRunner]. It parses the outer spec, decodes the
// application-owned registry overlay that StartJob will parse again, and, when the factory
// supports it, performs application-level validation. The active job and readiness state remain
// untouched.
func (r *runner) ValidateJob(ctx context.Context, config string) error {
	spec, err := parseJobSpec(ctx, config)
	if err != nil {
		return err
	}
	// Decode-only mirror of the chainaccess.NewRegistry parse in StartJob. This rejects TOML syntax
	// errors before the old job is stopped without constructing accessors. Removed
	// blockchain_infos sections are ignored; NewRegistry logs a warning when the job starts.
	// Application-specific checks are handled by the factory validator below.
	var genericConfig chainaccess.GenericConfig
	if _, err := toml.Decode(spec.AppConfig, &genericConfig); err != nil {
		return fmt.Errorf("validate chain config: %w", err)
	}
	validator, ok := r.fac.(ServiceFactoryValidator)
	if !ok {
		return nil
	}
	if err := validator.Validate(spec); err != nil {
		return fmt.Errorf("validate application config: %w", err)
	}
	return nil
}

// StartJob implements [lifecycle.JobRunner].
// On Start failure, the factory is stopped best-effort and the deferred CloseAll
// releases accessors (in that order, so the factory drains readers first).
func (r *runner) StartJob(ctx context.Context, config string) (startErr error) {
	if r.applicationReady != nil {
		r.applicationReady.Store(false)
	}
	r.lggr.Infow("starting job")

	spec, err := parseJobSpec(ctx, config)
	if err != nil {
		return err
	}

	// Initialize registry, wrapping it so the keystore is injected into any
	// Accessor that implements KeystoreSetter.
	// Registry chain: NewRegistry > KeystoreRegistry (keystore injection) > AccessorCloserRegistry (accessor cleanup tracking).
	reg, err := chainaccess.NewRegistry(r.lggr, spec.AppConfig)
	if err != nil {
		return fmt.Errorf("failed to create registry: %w", err)
	}
	r.accCloser = NewAccessorCloserRegistry(r.lggr, NewKeystoreRegistry(r.lggr, reg, r.deps.Keystore))
	r.deps.Registry = r.accCloser

	// safety net
	defer func() {
		if startErr != nil {
			if cErr := r.accCloser.CloseAll(); cErr != nil {
				r.lggr.Warnw("close accessors after failed StartJob", "error", cErr)
			}
		}
	}()

	if err := r.fac.Start(ctx, spec, r.deps); err != nil {
		// The factory may have constructed and started components (profiler, writers,
		// coordinator) before failing. Stop them so a later StartJob — rollback restart or
		// pending-job retry — does not overwrite references to still-running components.
		if stopErr := r.fac.Stop(ctx); stopErr != nil {
			r.lggr.Warnw("stop factory after failed StartJob", "error", stopErr)
		}
		return err
	}
	if r.applicationReady != nil {
		r.applicationReady.Store(true)
	}
	return nil
}

// StopJob implements [lifecycle.JobRunner].
// CloseAll runs after factory.Stop so the coordinator drains its readers before underlying services are released.
func (r *runner) StopJob(ctx context.Context) error {
	if r.applicationReady != nil {
		r.applicationReady.Store(false)
	}
	var errs []error
	if err := r.fac.Stop(ctx); err != nil {
		errs = append(errs, fmt.Errorf("stop service factory: %w", err))
	}
	if r.accCloser != nil {
		if err := r.accCloser.CloseAll(); err != nil {
			errs = append(errs, fmt.Errorf("close accessors: %w", err))
		}
	}
	return errors.Join(errs...)
}

// A Bootstrapper manages the lifecycle of a CCIP standalone application.
type Bootstrapper struct {
	lggr logger.Logger

	// bootstrapper component configs
	configPath       string
	secretsPath      string
	config           *Config
	lifecycleManager *lifecycle.Manager
	infoServer       *infoServer
	keys             []keyToInit

	// mode is the resolved app-config mode (jd or local), read from the bootstrap config in
	// NewBootstrapper. Routing in Start() switches on it.
	mode AppConfigMode

	// localConfigPath is the app config file read in local mode (config.LocalAppConfigPath).
	localConfigPath string

	// gcpKMSKeystoreFactory builds the Cloud KMS keystore adapter when the keystore backend is
	// "kms" with provider "gcp".
	gcpKMSKeystoreFactory func(ctx context.Context, nameToID map[string]string) (keystore.Keystore, error)

	// application
	fac              ServiceFactory
	name             string
	applicationReady atomic.Bool

	// accCloser is set by startLocal; JD mode uses runner.accCloser instead.
	accCloser *AccessorCloserRegistry

	// svcCancel cancels the long-lived context that backs the local-mode config watcher and the
	// service it eventually starts. It is nil unless local mode is waiting for its app config file
	// (see startLocal); Stop calls it to unblock the watcher and stop the service.
	svcCancel context.CancelFunc
	// watcherWG tracks the local-mode config-watcher goroutine so Stop can wait for it to finish.
	watcherWG sync.WaitGroup
	// localStartErr carries a failure from the local-mode config watcher's deferred service start back
	// to Run, so a start failure after config delivery is fatal (the process exits) — matching the
	// synchronous path, where a start error propagates to main. Buffered (size 1) and non-nil only
	// while waiting for the app config file. nil in every other mode, so Run's receive never fires.
	localStartErr chan error
	// pyroscope is a saved reference to profiler to close it on stop
	pyroscope *pyroscope.Profiler
	// configRecorder records the beholder config metric; closed on stop.
	configRecorder *monitoring.ConfigRecorder
	healthRecorder *health.MetricsRecorder
}

// NewBootstrapper creates a new [Bootstrapper] with the given config and service factory.
func NewBootstrapper(
	name string,
	fac ServiceFactory,
	opts ...Option,
) (*Bootstrapper, error) {
	b := &Bootstrapper{
		fac:  fac,
		name: name,
	}
	b.gcpKMSKeystoreFactory = func(ctx context.Context, nameToID map[string]string) (keystore.Keystore, error) {
		return keys.NewGCPKMSKeystore(ctx, nameToID)
	}
	for _, opt := range opts {
		if err := opt(b); err != nil {
			return nil, fmt.Errorf("failed to apply option: %w", err)
		}
	}

	// The bootstrap operator config (BOOTSTRAPPER_CONFIG_PATH, default /etc/config.toml) is always
	// loaded; its top-level app_config_mode key selects the lifecycle. Non-secret config first, then
	// overlay the secrets file (if present) so it wins for any section it defines. The config is
	// loaded before keys are decided because the CSA injection below is mode- and backend-driven.
	b.config = &Config{}
	paths := bootstrapConfigPaths(b.configPath, b.secretsPath)
	mode, err := LoadAndValidateConfig(paths, b.config)
	if err != nil {
		return nil, fmt.Errorf("failed to load bootstrap config (%v): %w", paths, err)
	}
	b.mode = mode
	if mode == AppConfigModeLocal {
		b.localConfigPath = b.config.LocalAppConfigPath
	}

	// A declared chain the family's mounted config cannot serve fails here, at boot, rather than
	// when the first message for it arrives. Runs in both modes: the declaration is wrong either
	// way, and the local mode's config watcher would otherwise hide it behind a waiting service.
	// The check is the family's own — bootstrap only groups the declaration by family; a family
	// that registered no coverage checker (chainaccess.RegisterDeclaredChainCoverageChecker) has
	// no family-local config contract to enforce and is skipped.
	if err := chainaccess.CheckDeclaredChainCoverage(declaredChainsByFamily(b.config.Chains)); err != nil {
		return nil, err
	}

	// Inject the default CSA key when the caller did not declare one and this mode/backend
	// combination calls for one (see needsCSAKey).
	if !hasCSAKey(b.keys) && b.needsCSAKey() {
		b.keys = append([]keyToInit{{DefaultCSAKeyName, csaKeyPurpose, keystore.Ed25519}}, b.keys...)
	}

	// init tmp logger
	b.lggr, err = logging.InitLogger(b.name, "", monitoring.Config{})
	if err != nil {
		return nil, fmt.Errorf("failed to init logger: %w", err)
	}

	return b, nil
}

func (b *Bootstrapper) initMonitoring(ctx context.Context, signer crypto.Signer) error {
	// do not fall back b.config to it
	mon := monitoring.Config{}
	if b.config != nil && b.config.Monitoring != nil {
		mon = *b.config.Monitoring
	}
	// The app knows its own name; an operator-supplied service.name still wins.
	mon.Beholder.TelemetryAttributes = monitoring.WithDefaultServiceName(mon.Beholder.TelemetryAttributes, b.name)
	err := monitoring.SetupBeholder(mon.Beholder, signer, b.fac.MetricViews())
	if err != nil {
		return fmt.Errorf("failed to setup beholder: %w", err)
	}
	if mon.Beholder.Enabled {
		if err := health.RecordVersion(ctx); err != nil {
			b.lggr.Warnw("Failed to record binary version", "error", err)
		}
	}
	lggr, err := logging.InitLogger(b.name, mon.LogLevel, mon)
	if err != nil {
		return fmt.Errorf("failed to init logger: %w", err)
	}
	if b.lggr != nil {
		_ = b.lggr.Sync() // stdout sync always fails on Linux/macOS, safe to ignore
		b.lggr = lggr
	}
	b.lggr = lggr
	pyroscopeProfiler, err := monitoring.SetupPyroscope(lggr, b.name, mon.Pyroscope)
	if err != nil {
		return fmt.Errorf("failed to setup pyroscope: %w", err)
	}
	b.pyroscope = pyroscopeProfiler
	// Started here, after SetupBeholder has installed the client, and only from the bootstrapper:
	// the app and the bootstrapper share a process, so a second recorder would duplicate the series.
	// Nothing to report when Beholder is off, and no goroutine worth waking for it.
	if mon.Beholder.Enabled {
		b.configRecorder, err = monitoring.StartConfigRecorder(ctx, lggr)
		if err != nil {
			return err
		}
	}
	lggr.Infow("Monitoring initialized", "config", mon)
	return nil
}

func (b *Bootstrapper) startHealthMetrics(ctx context.Context) {
	if b.config.Monitoring == nil || !b.config.Monitoring.Beholder.Enabled {
		return
	}
	manager := health.NewManager(b.lggr)
	manager.Register(bootstrapHealth{lifecycleManager: b.lifecycleManager, infoServer: b.infoServer})
	recorder, err := health.NewMetricsRecorder(b.lggr, manager, attribute.String("layer", "bootstrap"))
	if err == nil {
		err = recorder.Start(ctx)
	}
	if err != nil {
		b.lggr.Warnw("Failed to start bootstrap health metrics", "error", err)
		return
	}
	b.healthRecorder = recorder
}

func (b *Bootstrapper) stopHealthMetrics() {
	if b.healthRecorder != nil {
		if err := b.healthRecorder.Close(); err != nil {
			b.lggr.Warnw("Failed to stop bootstrap health metrics", "error", err)
		}
		b.healthRecorder = nil
	}
}

// bootstrapHealth tracks the infrastructure lifecycle independently of application readiness.
type bootstrapHealth struct {
	lifecycleManager *lifecycle.Manager
	infoServer       *infoServer
}

func (h bootstrapHealth) Name() string { return "bootstrap" }

func (h bootstrapHealth) Ready() error {
	if h.lifecycleManager != nil {
		if err := h.lifecycleManager.Ready(); err != nil {
			return err
		}
	}
	if h.infoServer != nil {
		return h.infoServer.Ready()
	}
	return nil
}

func (h bootstrapHealth) HealthReport() map[string]error { return nil }

// chainTypeFromString maps a config chain type string to the proto ChainType enum.
// It uses the proto-generated ChainType_value map so new enum values are supported
// automatically without any code change here.
func chainTypeFromString(s string) (pb.ChainType, error) {
	key := "CHAIN_TYPE_" + strings.ToUpper(s)
	if v, ok := pb.ChainType_value[key]; ok {
		return pb.ChainType(v), nil
	}
	return pb.ChainType_CHAIN_TYPE_UNSPECIFIED, fmt.Errorf("unknown chain type %q", s)
}

// declaredChainsByFamily groups the bootstrap config's [[chains]] entries by chain family, keyed
// the way chainaccess registers families (the lower-cased chain type matches the chain-selectors
// family string the drivers register under, e.g. "EVM" -> "evm"). It is the only translation the
// declared-chain coverage check needs from bootstrap: everything family-specific sits behind the
// family's registered checker.
func declaredChainsByFamily(chains []ChainRegistration) map[chainaccess.ChainFamily][]string {
	byFamily := make(map[chainaccess.ChainFamily][]string)
	for _, chain := range chains {
		family := chainaccess.ChainFamily(strings.ToLower(chain.Type))
		byFamily[family] = append(byFamily[family], chain.ID)
	}
	return byFamily
}

// buildUpdateNodeRequest constructs the UpdateNodeRequest to send to JD on connect.
// It reads the public key for each key in signingKeyNames and builds one ChainConfig
// entry per chain in chains. Each OCRKeyBundle carries OnchainSigningPubKey (canonical
// secp256k1 public key) and OnchainSigningAddress (EVM-derived address for secp256k1
// chains, or the chain-native address format for Solana).
// Returns nil if there are no signing keys or no chains declared.
func buildUpdateNodeRequest(
	ctx context.Context,
	ks keystore.Keystore,
	signingKeyNames []string,
	chains []ChainRegistration,
) (*pb.UpdateNodeRequest, error) {
	if len(signingKeyNames) == 0 || len(chains) == 0 {
		return nil, nil
	}

	resp, err := ks.GetKeys(ctx, keystore.GetKeysRequest{KeyNames: signingKeyNames})
	if err != nil {
		return nil, fmt.Errorf("failed to get signing keys from keystore: %w", err)
	}
	if len(resp.Keys) == 0 {
		return nil, fmt.Errorf("no signing keys found in keystore for names %v", signingKeyNames)
	}
	signingKey := resp.Keys[0]

	chainConfigs := make([]*pb.ChainConfig, 0, len(chains))
	for _, chain := range chains {
		chainType, err := chainTypeFromString(chain.Type)
		if err != nil {
			return nil, err
		}
		// OnchainSigningAddress is always the EVM-derived address for all chain
		// families — family-specific consumers read OnchainSigningPubKey via a
		// SigningIdentityReader instead. This keeps chain-specific derivation out of
		// generic changeset code.
		addr, _, err := keys.EVMAddressFromPublicKey(signingKey.KeyInfo.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("chain %s/%s: %w", chain.Type, chain.ID, err)
		}
		chainConfigs = append(chainConfigs, &pb.ChainConfig{
			Chain: &pb.Chain{Type: chainType, Id: chain.ID},
			Ocr2Config: &pb.OCR2Config{
				Enabled: true,
				OcrKeyBundle: &pb.OCR2Config_OCRKeyBundle{
					OnchainSigningAddress: addr,
					OnchainSigningPubKey:  keys.RawPubKeyHex(signingKey.KeyInfo.PublicKey),
				},
			},
		})
	}

	return &pb.UpdateNodeRequest{ChainConfigs: chainConfigs}, nil
}

// startWithJDLifecycle initializes all components required for the JD lifecycle manager and starts it.
func (b *Bootstrapper) startWithJDLifecycle(ctx context.Context) error {
	db, err := connectToDB(ctx, b.config.DB.URL)
	if err != nil {
		return fmt.Errorf("failed to connect to bootstrapper database: %w", err)
	}

	keyStore, csaSigner, err := b.initializeKeystore(ctx, b.config.Keystore, db, b.keys, b.config.KeyImport)
	if err != nil {
		return fmt.Errorf("failed to initialize keystore: %w", err)
	}
	// Unreachable in practice — NewBootstrapper injects the default CSA key in JD mode — but the JD
	// client cannot authenticate without it, so fail fast with a precise message rather than a
	// nil-signer panic deep in the WSRPC stack.
	if csaSigner == nil {
		return fmt.Errorf("JD mode requires a CSA key (purpose %q) for JD authentication, but none was declared", csaKeyPurpose)
	}

	err = b.initMonitoring(ctx, csaSigner)
	if err != nil {
		return fmt.Errorf("failed to initialize monitoring: %w", err)
	}

	jdPublicKey, err := keys.DecodeEd25519PublicKey(b.config.JD.ServerCSAPublicKey)
	if err != nil {
		return fmt.Errorf("failed to get JD public key: %w", err)
	}
	jdClient := jdclient.New(csaSigner, jdPublicKey, b.config.JD.ServerWSRPCURL, b.lggr)

	// b.keys is populated by WithKey options; collect names of signing keys to publish.
	var signingKeyNames []string
	for _, k := range b.keys {
		if k.keyType == keystore.ECDSA_S256 {
			signingKeyNames = append(signingKeyNames, k.name)
		}
	}
	if len(signingKeyNames) > 1 {
		return fmt.Errorf("expected at most one ECDSA_S256 signing key, got %d: %v", len(signingKeyNames), signingKeyNames)
	}

	var onConnectHook func(ctx context.Context) error
	if len(signingKeyNames) > 0 && len(b.config.Chains) > 0 {
		ks := keyStore
		chains := b.config.Chains
		names := signingKeyNames
		onConnectHook = func(ctx context.Context) error {
			req, err := buildUpdateNodeRequest(ctx, ks, names, chains)
			if err != nil {
				return fmt.Errorf("failed to build UpdateNodeRequest: %w", err)
			}
			if req == nil {
				return nil
			}
			return jdClient.UpdateNode(ctx, req)
		}
	}

	// Surface the operator-provided monitoring config to the service. Only the JD path populates this;
	// static-TOML mode (startWithAppConfig) loads no bootstrap config and leaves it nil.
	deps := ServiceDeps{
		Logger:   b.lggr,
		Keystore: keyStore,
	}
	// The service's /health reports degraded while JD has not taken this node's chain configs.
	var nodeSync *lifecycle.HookStatus
	if onConnectHook != nil {
		nodeSync = lifecycle.NewHookStatus("jd.UpdateNode")
		deps.HealthReporters = append(deps.HealthReporters, nodeSync)
	}

	jobRunner := &runner{lggr: b.lggr, fac: b.fac, deps: deps, applicationReady: &b.applicationReady}

	jdMetrics, err := lifecycle.InitMetrics()
	if err != nil {
		b.lggr.Warnw("Failed to init JD lifecycle metrics; continuing without metrics", "error", err)
		jdMetrics = nil
	}
	lifecycleManager, err := lifecycle.NewManager(lifecycle.Config{
		JDClient:            jdClient,
		JobStore:            jobstore.NewPostgresStore(db),
		Runner:              jobRunner,
		Logger:              logger.Named(b.lggr, "LifecycleManager"),
		Metrics:             jdMetrics,
		OnConnectHook:       onConnectHook,
		OnConnectHookStatus: nodeSync,
	})
	if err != nil {
		return fmt.Errorf("failed to create lifecycle manager: %w", err)
	}

	if err := lifecycleManager.Start(ctx); err != nil {
		return fmt.Errorf("failed to start lifecycle manager: %w", err)
	}
	b.lifecycleManager = lifecycleManager

	infoServer := newInfoServer(b.lggr, keyStore, b.config.Server.ListenPort, &b.applicationReady)
	if err := infoServer.Start(ctx); err != nil {
		return fmt.Errorf("failed to start info server: %w", err)
	}
	b.infoServer = infoServer
	b.startHealthMetrics(ctx)

	return nil
}

// startLocal runs the service without JD. When a keystore backend is configured it initializes
// the keystore (and, if a [server] port is set, the info server) so signing services work;
// without one it runs keystore-less. There is no JD client, no lifecycle manager, and
// no signing-key sync to JD.
//
// The keystore backend is selected by [keystore].backend:
//   - "postgres" (default): requires both [db].url and [keystore].password.
//   - "kms": requires a [keystore.kms] key ID for every declared key; no DB or password needed.
//     ed25519_key_id is optional in this mode — set it to give the node a CSA key for Beholder
//     auth, omit it to run with no Ed25519 key at all.
//
// The app config is read from a local file. Two delivery modes are supported, chosen by whether the
// file is present at startup:
//
//   - present: the service starts synchronously. This is the token verifier and
//     the existing local-mode callers that mount the config at container start.
//   - absent (keystore + info server only): the keystore and info server come up immediately and
//     startLocal returns, then a background watcher waits for the file to appear and starts the
//     service once it does.
func (b *Bootstrapper) startLocal(ctx context.Context) error {
	// A keystore is initialized when a keystore backend is configured:
	// - KMS backend: no DB or password needed.
	// - Postgres backend (default): both [db].url and [keystore].password are required.
	// Services that sign (committee verifier, executor) supply them; the token verifier does not.
	var keyStore keystore.Keystore
	var csaSigner crypto.Signer

	// Validate backend string so a typo fails loudly instead of silently falling
	// back to the postgres path and running keystore-less.
	backend, err := b.config.Keystore.resolveBackend()
	if err != nil {
		return fmt.Errorf("invalid keystore config: %w", err)
	}
	switch backend {
	case KeystoreBackendKMS:
		keyStore, csaSigner, err = b.initializeKeystore(ctx, b.config.Keystore, nil, b.keys, b.config.KeyImport)
		if err != nil {
			return fmt.Errorf("failed to initialize KMS keystore: %w", err)
		}
	default:
		// Postgres backend: A keystore is initialized only when both the DB URL and keystore password are configured.
		dbURL := strings.TrimSpace(b.config.DB.URL)
		ksPassword := strings.TrimSpace(b.config.Keystore.Password)
		switch {
		case dbURL != "" && ksPassword != "":
			db, err := connectToDB(ctx, dbURL)
			if err != nil {
				return fmt.Errorf("failed to connect to bootstrapper database: %w", err)
			}
			keyStore, csaSigner, err = b.initializeKeystore(ctx, b.config.Keystore, db, b.keys, b.config.KeyImport)
			if err != nil {
				return fmt.Errorf("failed to initialize keystore: %w", err)
			}
		case dbURL != "" || ksPassword != "":
			// Exactly one of [db]/[keystore] is set — almost certainly a misconfiguration. Warn loudly:
			// running keystore-less here would surface later as a confusing nil-keystore failure in a
			// signing service.
			b.lggr.Warnw("local mode: bootstrap config sets only one of [db].url / [keystore].password; "+
				"both are required to initialize the keystore, so the service will run keystore-less",
				"hasDBURL", dbURL != "", "hasKeystorePassword", ksPassword != "")
		}
	}

	if err := b.initMonitoring(ctx, csaSigner); err != nil {
		return fmt.Errorf("failed to initialize monitoring: %w", err)
	}

	// The info server exposes health/key inspection. It needs a keystore and a configured port; in
	// local mode [server] is optional, so start it only when both are present. It comes up before the
	// app config is read so that key discovery works while a not-yet-present config is awaited.
	if keyStore != nil && b.config.Server.ListenPort != 0 {
		infoServer := newInfoServer(b.lggr, keyStore, b.config.Server.ListenPort, &b.applicationReady)
		if err := infoServer.Start(ctx); err != nil {
			return fmt.Errorf("failed to start info server: %w", err)
		}
		b.infoServer = infoServer
	}
	b.startHealthMetrics(ctx)

	// Defer the service start until the config file is present. The watch path requires a keystore
	// and info server (its whole purpose is exposing signing keys while the config is provisioned);
	// a keystore-less service (token verifier) always takes the synchronous path, where a missing
	// file is an immediate, clear error.
	if b.infoServer != nil && !localConfigFileReady(b.localConfigPath) {
		svcCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		b.svcCancel = cancel
		b.localStartErr = make(chan error, 1)
		b.lggr.Infow("local mode: app config not present yet; serving keys and waiting for it to appear",
			"path", b.localConfigPath)
		b.watcherWG.Add(1)
		go b.watchForConfigAndStart(svcCtx, keyStore)
		return nil
	}

	if err := b.startLocalService(ctx, keyStore); err != nil {
		b.stopHealthMetrics()
		return err
	}
	return nil
}

// startLocalService reads the app config file, builds the accessor registry (injecting the keystore
// when one exists), and starts the service factory. It is the shared tail of both the synchronous and
// the watch-and-start local paths.
func (b *Bootstrapper) startLocalService(ctx context.Context, keyStore keystore.Keystore) (startErr error) {
	b.applicationReady.Store(false)
	appCfg, err := os.ReadFile(b.localConfigPath)
	if err != nil {
		return fmt.Errorf("failed to read local app config %q: %w", b.localConfigPath, err)
	}

	reg, err := chainaccess.NewRegistry(b.lggr, string(appCfg))
	if err != nil {
		return fmt.Errorf("failed to create registry: %w", err)
	}
	// Inject the keystore into accessors only when one exists; wrapping with a nil keystore would
	// push nil into any KeystoreSetter accessor.
	inner := reg
	if keyStore != nil {
		inner = NewKeystoreRegistry(b.lggr, reg, keyStore)
	}
	b.accCloser = NewAccessorCloserRegistry(b.lggr, inner)
	// safety net for partial-Start failure since Bootstrapper.Stop is not guaranteed
	defer func() {
		if startErr != nil {
			if cErr := b.accCloser.CloseAll(); cErr != nil {
				b.lggr.Warnw("close accessors after failed startLocal", "error", cErr)
			}
			b.accCloser = nil
		}
	}()

	js := JobSpec{Name: "local", AppConfig: string(appCfg)}
	if err := b.fac.Start(ctx, js, ServiceDeps{Logger: b.lggr, Keystore: keyStore, Registry: b.accCloser}); err != nil {
		if stopErr := b.fac.Stop(ctx); stopErr != nil {
			b.lggr.Warnw("stop factory after failed startLocal", "error", stopErr)
		}
		return err
	}
	b.applicationReady.Store(true)
	return nil
}

// watchForConfigAndStart polls for the local app config file and starts the service once it appears.
// It polls indefinitely until the file appears or ctx is canceled (Stop) — there is no wait timeout,
// because in a live deployment the operator may provision the config an arbitrary amount of time after
// the node starts. A start failure is logged rather than fatal: the info server stays up, so the
// operator/devenv can see the container is running but the service never became ready (devenv confirms
// readiness via the service's own health endpoint after it delivers the config).
func (b *Bootstrapper) watchForConfigAndStart(ctx context.Context, keyStore keystore.Keystore) {
	defer b.watcherWG.Done()
	ticker := time.NewTicker(localConfigPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			b.lggr.Infow("local mode: stopped waiting for app config", "path", b.localConfigPath)
			return
		case <-ticker.C:
			if !localConfigFileReady(b.localConfigPath) {
				continue
			}
			b.lggr.Infow("local mode: app config appeared, starting service", "path", b.localConfigPath)
			if err := b.startLocalService(ctx, keyStore); err != nil {
				// Hand the failure to Run so the process exits, as it would on the synchronous path.
				// The error is not logged here: it is returned up to main, whose existing handling
				// surfaces it (and avoids re-logging a value flagged as sensitive by static analysis —
				// the error names config sources, not credential values).
				select {
				case b.localStartErr <- err:
				default:
				}
			}
			return
		}
	}
}

// localConfigFileReady reports whether the local app config file exists and is non-empty. The
// non-empty check guards against reading a file mid-write; devenv writes it atomically (temp + rename)
// so a size greater than zero means the full config is present.
func localConfigFileReady(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

// Start routes to the mode-specific startup path resolved in [NewBootstrapper].
func (b *Bootstrapper) Start(ctx context.Context) error {
	if b.lggr == nil {
		return fmt.Errorf("bootstrapper has no logger")
	}
	if b.mode == AppConfigModeJD {
		//nolint:noeagerio // fail-fast by design: the DB connection, migrations, and keystore are hard dependencies of any job, verified up front and bounded by the startup timeout
		return b.startWithJDLifecycle(ctx)
	}
	//nolint:noeagerio // fail-fast by design: same as the JD path above; a misconfigured local deployment should exit, not idle
	return b.startLocal(ctx)
}

// Stop shuts down all active components. The two modes own mutually exclusive sets of objects, so
// stopping every non-nil field covers both without double-stopping:
//   - JD mode: the lifecycle manager and info server are stopped; accessor cleanup is owned by
//     runner.StopJob, invoked by the lifecycle manager.
//   - Local mode: factory.Stop runs first, then accCloser.CloseAll; the info server is stopped if
//     it was started.
func (b *Bootstrapper) Stop(ctx context.Context) error {
	b.stopHealthMetrics()
	b.applicationReady.Store(false)
	if b.lifecycleManager != nil {
		if err := b.lifecycleManager.Stop(); err != nil {
			return fmt.Errorf("failed to stop lifecycle manager: %w", err)
		}
	}
	if b.infoServer != nil {
		if err := b.infoServer.Stop(ctx); err != nil {
			return fmt.Errorf("failed to stop info server: %w", err)
		}
	}
	if b.pyroscope != nil {
		err := b.pyroscope.Stop()
		if err != nil {
			return fmt.Errorf("failed to stop pyroscope: %w", err)
		}
	}
	if b.configRecorder != nil {
		if err := b.configRecorder.Close(); err != nil {
			return fmt.Errorf("failed to stop beholder config recorder: %w", err)
		}
		b.configRecorder = nil
	}
	if b.mode == AppConfigModeLocal {
		return b.stopLocal(ctx)
	}
	return nil
}

// stopLocal tears down the local-mode service: it unblocks the config watcher (if still waiting) and
// waits for it, so a service start racing with shutdown finishes or aborts before the factory is
// stopped and accessors are closed.
func (b *Bootstrapper) stopLocal(ctx context.Context) error {
	if b.svcCancel != nil {
		b.svcCancel()
	}
	b.watcherWG.Wait()

	var errs []error
	if err := b.fac.Stop(ctx); err != nil {
		errs = append(errs, fmt.Errorf("failed to stop service factory: %w", err))
	}
	if b.accCloser != nil {
		if err := b.accCloser.CloseAll(); err != nil {
			errs = append(errs, fmt.Errorf("failed to close accessors: %w", err))
		}
		b.accCloser = nil
	}
	return errors.Join(errs...)
}

func connectToDB(ctx context.Context, connStr string) (*sqlx.DB, error) {
	db, err := sqlx.ConnectContext(ctx, "postgres", connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to bootstrapper database: %w", err)
	}
	if err := dbpkg.RunMigrationsContext(ctx, db); err != nil {
		return nil, fmt.Errorf("failed to run bootstrapper database migrations: %w", err)
	}
	return db, nil
}

func hasCSAKey(keys []keyToInit) bool {
	for _, k := range keys {
		if k.purpose == csaKeyPurpose {
			return true
		}
	}
	return false
}

// CSAKeyRequired reports whether the bootstrapper provisions a default CSA (Ed25519) key for the
// given keystore config. It is the single source of truth shared by the bootstrapper and external tooling such as devenv, which must know whether the info
// server will expose a CSA key before requesting it.
//
// The CSA key exists in every case except a KMS backend with no CSA key configured: postgres always
// generates one for free; KMS uses ed25519_key_id, or the key_ids entry for DefaultCSAKeyName.
func CSAKeyRequired(ks KeystoreConfig) bool {
	backend, err := ks.resolveBackend()
	if err != nil {
		// Unreachable: the backend string was validated during config load. Default to injecting,
		// matching the postgres behavior.
		return true
	}
	if backend == KeystoreBackendKMS {
		if ks.KMS.usesKeyIDs() {
			_, ok := ks.KMS.KeyIDs[DefaultCSAKeyName]
			return ok
		}
		return ks.KMS.Ed25519KeyID != ""
	}
	return true
}

// needsCSAKey reports whether this bootstrapper's keystore backend calls for a CSA key.
func (b *Bootstrapper) needsCSAKey() bool {
	return CSAKeyRequired(b.config.Keystore)
}

// resolveBootstrapConfigPath returns the effective bootstrap config path: the explicitly-provided
// path takes precedence, then BOOTSTRAPPER_CONFIG_PATH, then DefaultConfigPath.
func resolveBootstrapConfigPath(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv(ConfigPathEnv); env != "" {
		return env
	}
	return DefaultConfigPath
}

// resolveBootstrapSecretsPath returns the effective bootstrap secrets path — the explicitly-provided
// path, then BOOTSTRAPPER_SECRETS_PATH, then DefaultSecretsPath — but only if that path points at an
// existing file. The secrets file is optional: absence returns "" so the caller skips the overlay,
// which is what keeps a legacy monolithic config (with [db]/[keystore] inline) working.
func resolveBootstrapSecretsPath(explicit string) string {
	path := explicit
	if path == "" {
		path = os.Getenv(SecretsPathEnv)
	}
	if path == "" {
		path = DefaultSecretsPath
	}
	if _, err := os.Stat(path); err != nil { //nolint:gosec // G703: path is a trusted operator-provided config path
		return ""
	}
	return path
}

// bootstrapConfigPaths returns the ordered list of files to decode in JD mode: the non-secret config
// file, followed by the secrets file only when one is present. Later files overlay earlier ones, so
// the secrets file wins for any section it defines.
func bootstrapConfigPaths(explicitConfig, explicitSecrets string) []string {
	paths := []string{resolveBootstrapConfigPath(explicitConfig)}
	if secretsPath := resolveBootstrapSecretsPath(explicitSecrets); secretsPath != "" {
		paths = append(paths, secretsPath)
	}
	return paths
}

func (b *Bootstrapper) initializeKeystore(
	ctx context.Context,
	ksCfg KeystoreConfig,
	db *sqlx.DB,
	requiredKeys []keyToInit,
	keyImport *KeyImport,
) (keystore.Keystore, crypto.Signer, error) {
	backend, err := ksCfg.resolveBackend()
	if err != nil {
		return nil, nil, fmt.Errorf("invalid keystore backend: %w", err)
	}

	importKeyName, importSpec, err := resolveKeyImport(backend, requiredKeys, keyImport)
	if err != nil {
		return nil, nil, err
	}

	var ks keystore.Keystore
	switch backend {
	case KeystoreBackendKMS:
		nameToID, err := buildKMSNameMap(ksCfg.KMS, requiredKeys)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid KMS config: %w", err)
		}
		provider, err := ksCfg.KMS.resolveProvider()
		if err != nil {
			return nil, nil, fmt.Errorf("invalid KMS config: %w", err)
		}
		switch provider {
		case KMSProviderGCP:
			ks, err = b.gcpKMSKeystoreFactory(ctx, nameToID)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to load GCP KMS keystore: %w", err)
			}
		case KMSProviderAWS:
			aws := ksCfg.KMS.AWS()
			ks, err = keys.NewKMSKeystore(ctx, aws.Profile, aws.Region, nameToID)
			if err != nil {
				return nil, nil, fmt.Errorf("failed to load KMS keystore: %w", err)
			}
		}
	default: // postgres
		ks, err = keystore.LoadKeystore(ctx, keys.NewPGStorage(db, "default"), ksCfg.Password)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to load keystore: %w", err)
		}
		for _, k := range requiredKeys {
			if importKeyName != "" && k.name == importKeyName {
				if err := keys.EnsureImportedKey(ctx, b.lggr, ks, k.name, k.purpose, k.keyType, importSpec); err != nil {
					return nil, nil, fmt.Errorf("failed to import key %q (purpose=%q, type=%v): %w", k.name, k.purpose, k.keyType, err)
				}
			} else if err := keys.EnsureKey(ctx, b.lggr, ks, k.name, k.purpose, k.keyType); err != nil {
				return nil, nil, fmt.Errorf("failed to ensure key %q (purpose=%q, type=%v): %w", k.name, k.purpose, k.keyType, err)
			}
		}
	}

	// The CSA signer backs JD auth (JD mode) and Beholder auth (both modes). It is built only when
	// a CSA-purpose key was declared; the modes that require one inject it in NewBootstrapper. A nil
	// signer is valid: Beholder then runs without auth headers, and the JD path guards explicitly.
	var csaSigner crypto.Signer
	if csaKeyName := findCSAKeyName(requiredKeys); csaKeyName != "" {
		csaSigner, err = keys.NewCSASigner(ctx, ks, csaKeyName)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to get csa signer: %w", err)
		}
	}

	return ks, csaSigner, nil
}

// resolveKeyImport works out which keystore key the configured import populates.
//
// The operator does not name it. An application declares one key it can import into — a committee
// verifier its signing key, an executor its transmitter key — and the CSA key is never imported
// because a migration repoints the JD record at a freshly generated one instead. So the target is
// whichever declared key is not the CSA key, and there is nothing to mistype. An application that
// declared two would make the choice ambiguous, so that is an error rather than a guess.
//
// KMS is rejected outright: the point of that backend is that private key material never leaves
// KMS, so there is nowhere to import an exported key to. An operator migrating off a Chainlink node
// onto KMS has to import the key into KMS themselves and point [keystore.kms] at it.
func resolveKeyImport(backend KeystoreBackend, requiredKeys []keyToInit, keyImport *KeyImport) (string, keys.Import, error) {
	if keyImport == nil {
		return "", keys.Import{}, nil
	}
	if backend == KeystoreBackendKMS {
		return "", keys.Import{}, fmt.Errorf(
			"[key_import] is not supported with the KMS keystore backend: KMS holds the private key and " +
				"cannot have one imported into it through this config. Import the exported key into KMS " +
				"directly and set [keystore.kms] key IDs instead")
	}

	var candidates []string
	for _, k := range requiredKeys {
		if k.purpose != csaKeyPurpose {
			candidates = append(candidates, k.name)
		}
	}
	switch len(candidates) {
	case 1:
		return candidates[0], keyImport.ToKeysImport(), nil
	case 0:
		return "", keys.Import{}, fmt.Errorf(
			"a key_import is configured but this application declares no importable key")
	default:
		return "", keys.Import{}, fmt.Errorf(
			"a key_import is configured but this application declares %d importable keys (%v), "+
				"so which one to import is ambiguous", len(candidates), candidates)
	}
}

// buildKMSNameMap maps logical key names to KMS key identifiers (a Key ID/ARN for AWS, or a
// CryptoKeyVersion resource name for GCP). With key_ids, every declared key must be mapped by name;
// otherwise each key draws from its per-type field. The supported key types and the config field
// each draws its identifier from are declared as data (keyIDByType) rather than control flow, so
// adding a type is a one-line table entry.
func buildKMSNameMap(cfg KMSKeystoreConfig, requiredKeys []keyToInit) (map[string]string, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	provider, err := cfg.resolveProvider()
	if err != nil {
		return nil, err
	}
	validateKeyID := keys.ValidateAWSKeyID
	if provider == KMSProviderGCP {
		validateKeyID = keys.ValidateGCPKeyID
	}

	// keyType -> (configured Key ID, TOML field name for error messages).
	keyIDByType := map[keystore.KeyType]struct {
		id       string
		tomlName string
	}{
		keystore.Ed25519:    {cfg.Ed25519KeyID, "ed25519_key_id"},
		keystore.ECDSA_S256: {cfg.EcdsaKeyID, "ecdsa_key_id"},
	}

	nameToID := make(map[string]string, len(requiredKeys))
	assignedTo := make(map[string]string, len(requiredKeys)) // KMS Key ID -> first logical key assigned it
	for _, k := range requiredKeys {
		entry, supported := keyIDByType[k.keyType]
		if !supported {
			return nil, fmt.Errorf("KMS does not support key type %q for key %q", k.keyType, k.name)
		}
		if cfg.usesKeyIDs() {
			entry.id, entry.tomlName = cfg.KeyIDs[k.name], fmt.Sprintf("key_ids entry %q", k.name)
		}
		if entry.id == "" {
			return nil, fmt.Errorf("KMS %s is required for key %q (type %q)", entry.tomlName, k.name, k.keyType)
		}
		if err := validateKeyID(entry.id); err != nil {
			return nil, fmt.Errorf("KMS %s for key %q: %w", entry.tomlName, k.name, err)
		}
		// Each logical key must map to a distinct KMS key so reject sharing here, with a clearer error
		// than newKMSKeystore's duplicate-ID check.
		if prev, dup := assignedTo[entry.id]; dup {
			return nil, fmt.Errorf(
				"keys %q and %q both resolve to KMS Key ID %q (%s): each logical key needs a distinct KMS key",
				prev, k.name, entry.id, entry.tomlName)
		}
		assignedTo[entry.id] = k.name
		nameToID[k.name] = entry.id
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.KeyIDs)) {
		if _, declared := nameToID[name]; !declared {
			return nil, fmt.Errorf("KMS key_ids entry %q matches no key this application declares (declared: %v)",
				name, slices.Sorted(maps.Keys(nameToID)))
		}
	}
	return nameToID, nil
}

// findCSAKeyName returns the name of the key with the CSA purpose, or "" if none.
func findCSAKeyName(requiredKeys []keyToInit) string {
	for _, k := range requiredKeys {
		if k.purpose == csaKeyPurpose {
			return k.name
		}
	}
	return ""
}

// Option configures a [Bootstrapper].
type Option func(*Bootstrapper) error

// csaKeyPurpose marks the key used to authenticate to JD. It is the one key a migration never
// imports: the JD node record is repointed at a freshly generated CSA key instead, so no private
// key leaves the machine that made it.
const csaKeyPurpose = "csa"

type keyToInit struct {
	name    string
	purpose string
	keyType keystore.KeyType
}

// WithKey declares a key that the bootstrapper must ensure exists, creating it if absent. The caller
// is responsible for declaring every key it requires; there is no default signing-key set.
//
// The exception is the CSA key used for JD authentication: if no CSA-purpose key is declared, the
// default CSA key (DefaultCSAKeyName) is injected automatically whenever the mode and keystore
// backend call for one (see needsCSAKey) — always in JD mode; in local mode only for the postgres
// backend or a KMS backend with ed25519_key_id configured.
func WithKey(name, purpose string, keyType keystore.KeyType) Option {
	return func(b *Bootstrapper) error {
		b.keys = append(b.keys, keyToInit{
			name:    name,
			purpose: purpose,
			keyType: keyType,
		})
		return nil
	}
}

// withBootstrapperConfigPath is a test-only injection seam.
// We have this so that we can run parallel tests w/out t.Setenv, which is not thread-safe.
func withBootstrapperConfigPath(path string) Option {
	return func(b *Bootstrapper) error {
		b.configPath = path
		return nil
	}
}

// withBootstrapperSecretsPath is a test-only injection seam.
// We have this so that we can run parallel tests w/out t.Setenv, which is not thread-safe.
func withBootstrapperSecretsPath(path string) Option {
	return func(b *Bootstrapper) error {
		b.secretsPath = path
		return nil
	}
}

// gcpKMSKeystoreFactoryFn is the signature of the factory that builds the Cloud KMS keystore
// adapter for the bootstrap "kms" backend.
type gcpKMSKeystoreFactoryFn = func(ctx context.Context, nameToID map[string]string) (keystore.Keystore, error)

// withGCPKMSKeystoreFactory is only used in tests.
func withGCPKMSKeystoreFactory(fn gcpKMSKeystoreFactoryFn) Option {
	return func(b *Bootstrapper) error {
		b.gcpKMSKeystoreFactory = fn
		return nil
	}
}

// Run is a convenience function that loads config, creates a [Bootstrapper],
// starts it, and blocks until SIGINT or SIGTERM is received.
func Run(
	name string,
	fac ServiceFactory,
	opts ...Option,
) error {
	bootstrapper, err := NewBootstrapper(name, fac, opts...)
	if err != nil {
		return fmt.Errorf("failed to create bootstrapper: %w", err)
	}

	startCtx, startCancel := context.WithTimeout(context.Background(), defaultStartupTimeout)
	defer startCancel()

	if err := bootstrapper.Start(startCtx); err != nil {
		return fmt.Errorf("failed to start bootstrapper: %w", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// In local mode the app config may be delivered after startup; if the deferred service start then
	// fails, localStartErr fires and the process exits with that error (as the synchronous path does).
	// localStartErr is nil outside that path, so the receive simply never fires.
	var startErr error
	select {
	case <-sigCh:
		bootstrapper.lggr.Infow("Received shutdown signal, stopping bootstrapper...")
	case startErr = <-bootstrapper.localStartErr:
		bootstrapper.lggr.Errorw("service failed to start after app config was delivered; shutting down")
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), defaultShutdownTimeout)
	defer shutdownCancel()

	if err := bootstrapper.Stop(shutdownCtx); err != nil {
		if startErr != nil {
			return fmt.Errorf("service start failed (%w); also failed to stop bootstrapper: %v", startErr, err)
		}
		return fmt.Errorf("failed to stop bootstrapper: %w", err)
	}

	return startErr
}
