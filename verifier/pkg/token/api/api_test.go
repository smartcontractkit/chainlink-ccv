package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-ccv/protocol"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/monitoring"
	"github.com/smartcontractkit/chainlink-ccv/verifier/pkg/storage"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
)

func TestRateLimitingAppliedToVerificationsEndpoint(t *testing.T) {
	lggr := logger.Test(t)

	// Set up in-memory storage
	inmemoryStorage := storage.NewInMemory()
	ccvReader := storage.NewCCVReader(inmemoryStorage)

	// Set up fake monitoring
	mon := monitoring.NewFakeVerifierMonitoring()

	router, _ := NewHTTPAPI(lggr, ccvReader, nil, mon, func() bool { return true })

	// Use a valid messageID format (64 hex chars with 0x prefix)
	validMessageID := "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

	// First 10 requests should return 404 Not Found (message doesn't exist in storage)
	// But they should not be rate limited
	for i := range 10 {
		w := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/v1/verifications?messageID="+validMessageID, nil)
		require.NoError(t, err)
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusNotFound, w.Code, "Request %d should return 404 (message not found)", i)
	}

	// 11th request should be rate limited
	w := httptest.NewRecorder()
	req, err := http.NewRequest("GET", "/v1/verifications?messageID="+validMessageID, nil)
	require.NoError(t, err)
	router.ServeHTTP(w, req)
	assert.Equal(t, http.StatusTooManyRequests, w.Code, "Request should be rate limited after 10 requests")
}

func TestHealthEndpointsNotRateLimited(t *testing.T) {
	lggr := logger.Test(t)

	// Set up in-memory storage
	inmemoryStorage := storage.NewInMemory()
	ccvReader := storage.NewCCVReader(inmemoryStorage)

	// Set up fake monitoring
	mon := monitoring.NewFakeVerifierMonitoring()

	router, _ := NewHTTPAPI(lggr, ccvReader, nil, mon, func() bool { return true })

	// Health endpoints should not be rate limited
	// Make 20 requests to verify no rate limiting
	for i := range 20 {
		w := httptest.NewRecorder()
		req, err := http.NewRequest("GET", "/health/live", nil)
		require.NoError(t, err)
		router.ServeHTTP(w, req)
		assert.Equal(t, http.StatusOK, w.Code, "Health request %d should succeed (no rate limiting)", i)
	}
}

type unavailableReader struct{}

func (unavailableReader) Name() string { return "source reader" }
func (unavailableReader) Ready() error { return errors.New("chain RPC unavailable") }
func (r unavailableReader) HealthReport() map[string]error {
	return map[string]error{r.Name(): r.Ready()}
}

func TestApplicationReadinessDuringRPCOutage(t *testing.T) {
	var started bool
	router, _ := NewHTTPAPI(
		logger.Test(t), storage.NewCCVReader(storage.NewInMemory()),
		[]protocol.HealthReporter{unavailableReader{}}, monitoring.NewFakeVerifierMonitoring(),
		func() bool { return started },
	)
	get := func(path string, wantCode int) string {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, wantCode, w.Code, path)
		return w.Body.String()
	}
	get("/health/live", http.StatusOK)
	get("/health/ready", http.StatusServiceUnavailable)
	started = true
	require.JSONEq(t, `{"status":"ready","services":[]}`, get("/health/ready", http.StatusOK))
	require.Contains(t, get("/health", http.StatusServiceUnavailable), "chain RPC unavailable")
	started = false
	get("/health/ready", http.StatusServiceUnavailable)
	get("/health/live", http.StatusOK)
}
