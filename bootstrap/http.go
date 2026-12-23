package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/smartcontractkit/chainlink-ccv/bootstrap/keys"
	"github.com/smartcontractkit/chainlink-ccv/common/health"
	"github.com/smartcontractkit/chainlink-common/keystore"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-common/pkg/services"
)

const (
	GetKeyAddressesEndpoint  = "/keystore/reader/getaddresses"
	HealthEndpoint           = "/health"
	ApplicationReadyEndpoint = "/ready"
	LivenessEndpoint         = "/health/live"
	ReadinessEndpoint        = "/health/ready"

	// maxKeystoreRequestBodyBytes caps request bodies on the keystore reader endpoints.
	maxKeystoreRequestBodyBytes = 1 << 20 // 1 MiB
)

type infoServer struct {
	services.StateMachine

	srv        *http.Server
	lggr       logger.Logger
	listenPort int

	wg sync.WaitGroup

	keyStore         keystore.Keystore
	applicationReady *atomic.Bool
	healthManager    *health.Manager
	serveFailed      atomic.Bool
}

func newInfoServer(lggr logger.Logger, keyStore keystore.Keystore, listenPort int, applicationReady *atomic.Bool) *infoServer {
	return &infoServer{
		lggr:             lggr,
		listenPort:       listenPort,
		keyStore:         keyStore,
		applicationReady: applicationReady,
	}
}

func (s *infoServer) Start(ctx context.Context) error {
	return s.StartOnce("InfoServer", func() error {
		s.lggr.Infow("Starting HTTP server", "listen_port", s.listenPort)

		mux := http.NewServeMux()
		if s.keyStore != nil {
			mux.HandleFunc(GetKeysEndpoint, s.handleGetKeys)
			mux.HandleFunc(GetKeyAddressesEndpoint, s.handleGetKeyAddresses)
		}
		mux.HandleFunc(HealthEndpoint, s.handleLiveness)
		mux.HandleFunc(ApplicationReadyEndpoint, s.handleApplicationReady)
		mux.HandleFunc(LivenessEndpoint, s.handleLiveness)
		mux.HandleFunc(ReadinessEndpoint, s.handleReadiness)

		s.srv = &http.Server{
			Addr:              fmt.Sprintf(":%d", s.listenPort),
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}

		s.wg.Go(func() {
			if err := s.srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				s.serveFailed.Store(true)
				s.lggr.Errorw("HTTP server error", "error", err)
			}
		})

		return nil
	})
}

func (s *infoServer) Ready() error {
	if s.serveFailed.Load() {
		return errors.New("bootstrap info server failed to serve")
	}
	return s.StateMachine.Ready()
}

func (s *infoServer) handleReadiness(w http.ResponseWriter, r *http.Request) {
	response := s.healthManager.CheckReadiness(r.Context())
	if !s.applicationReady.Load() {
		response.Status = health.NotReady
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(response.StatusCode())
	if err := json.NewEncoder(w).Encode(response); err != nil {
		s.lggr.Errorw("failed to encode health response", "error", err)
	}
}

// handleLiveness is the shallow startup/liveness probe target: 200 once the HTTP
// server answers, matching the common/health liveness contract.
func (s *infoServer) handleLiveness(w http.ResponseWriter, r *http.Request) {
	s.lggr.Debugw("liveness request received")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(map[string]string{"status": "alive"}); err != nil {
		s.lggr.Errorw("failed to encode liveness response", "error", err)
	}
}

func (s *infoServer) handleApplicationReady(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.applicationReady == nil || !s.applicationReady.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		if err := json.NewEncoder(w).Encode(map[string]string{"status": "not_ready"}); err != nil {
			s.lggr.Errorw("failed to encode application readiness response", "error", err)
		}
		return
	}

	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(map[string]string{"status": "ready"}); err != nil {
		s.lggr.Errorw("failed to encode application readiness response", "error", err)
	}
}

func (s *infoServer) handleGetKeys(w http.ResponseWriter, r *http.Request) {
	s.lggr.Debugw("get keys request received")

	r.Body = http.MaxBytesReader(w, r.Body, maxKeystoreRequestBodyBytes)
	defer r.Body.Close() //nolint:errcheck

	// Parse body, should be JSON with KeyNames field.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	var req keystore.GetKeysRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	s.lggr.Debugw("get keys request parsed", "request", req)

	keysResponse, err := s.keyStore.GetKeys(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.lggr.Debugw("get keys response", "response", keysResponse)

	// Return the keys in the response.
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(keysResponse); err != nil {
		s.lggr.Errorw("failed to encode get keys response", "error", err)
	}
}

// handleGetKeyAddresses returns the checksummed onchain address for each requested keystore key.
// It exists so an operator reads a signing key's address directly instead of deriving it client-side
// from the raw public key (a keccak hash). Only ECDSA_S256 (secp256k1) keys carry a derivable EVM
// address, so a request naming any other key type is rejected.
func (s *infoServer) handleGetKeyAddresses(w http.ResponseWriter, r *http.Request) {
	s.lggr.Debugw("get key addresses request received")

	r.Body = http.MaxBytesReader(w, r.Body, maxKeystoreRequestBodyBytes)
	defer r.Body.Close() //nolint:errcheck

	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	var req keystore.GetKeysRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	keysResponse, err := s.keyStore.GetKeys(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	addresses := make(map[string]string, len(keysResponse.Keys))
	for _, k := range keysResponse.Keys {
		if k.KeyInfo.KeyType != keystore.ECDSA_S256 {
			http.Error(w, fmt.Sprintf(
				"key %q has type %s; an onchain address is only derivable from an ECDSA_S256 key",
				k.KeyInfo.Name, k.KeyInfo.KeyType,
			), http.StatusBadRequest)
			return
		}
		address, _, err := keys.EVMAddressFromPublicKey(k.KeyInfo.PublicKey)
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to derive address for key %q: %v", k.KeyInfo.Name, err),
				http.StatusInternalServerError)
			return
		}
		addresses[k.KeyInfo.Name] = address
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(addresses); err != nil {
		s.lggr.Errorw("failed to encode get key addresses response", "error", err)
	}
}

func (s *infoServer) Stop(ctx context.Context) error {
	return s.StopOnce("InfoServer", func() error {
		s.lggr.Infow("Stopping HTTP server", "listen_port", s.listenPort)
		err := s.srv.Shutdown(ctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			return fmt.Errorf("failed to shutdown HTTP server: %w", err)
		}
		s.wg.Wait()
		s.lggr.Infow("HTTP server stopped", "listen_port", s.listenPort)
		return nil
	})
}
