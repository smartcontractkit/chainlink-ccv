package readers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"

	"github.com/smartcontractkit/chainlink-ccv/common/httpclient"
	"github.com/smartcontractkit/chainlink-ccv/indexer/pkg/common"
	"github.com/smartcontractkit/chainlink-ccv/protocol"

	v1 "github.com/smartcontractkit/chainlink-ccv/integration/pkg/api/v1"
)

const (
	userAgent             = "chainlink-ccv-indexer/1.0"
	jsonContentType       = "application/json"
	defaultRequestTimeout = 10 * time.Second
)

var (
	_ protocol.VerifierResultsAPI = (*restReader)(nil)

	ErrResponseTooLarge = errors.New("response body exceeds maximum allowed size")
)

type RestReaderConfig struct {
	BaseURL          string                      // Base URL for the REST API
	Since            int64                       // Starting timestamp
	RequestTimeout   time.Duration               // Timeout for HTTP requests (default: 10s)
	MaxResponseBytes int                         // Maximum response body size in bytes (0 = use default)
	HTTPClient       *http.Client                // Custom HTTP client (optional)
	Logger           logger.Logger               // Logger instance (required)
	Metrics          common.IndexerMetricLabeler // Metrics instance (required)
	Resilience       ResilienceConfig            // Resilience policies (zero values use defaults)
}

type restReader struct {
	baseURL          string
	since            int64
	maxResponseBytes int
	httpClient       *http.Client
	lggr             logger.Logger
	m                common.IndexerMetricLabeler
}

// NewRestReader creates a new REST-based reader with resilience policies.
func NewRestReader(config RestReaderConfig) *ResilientReader {
	httpClient := config.HTTPClient
	if httpClient == nil {
		effectiveRequestTimeout := config.RequestTimeout
		if effectiveRequestTimeout == 0 {
			effectiveRequestTimeout = defaultRequestTimeout
		}
		httpClient = httpclient.New(effectiveRequestTimeout)
	}

	underlying := &restReader{
		baseURL:          config.BaseURL,
		since:            config.Since,
		maxResponseBytes: config.MaxResponseBytes,
		httpClient:       httpClient,
		lggr:             config.Logger,
		m:                config.Metrics,
	}

	return NewResilientReader(NewObservedReader(underlying, nil, config.Metrics), config.Logger, config.Resilience)
}

func (r *restReader) GetVerifications(ctx context.Context, messageIDs []protocol.Bytes32) (map[protocol.Bytes32]protocol.VerifierResult, error) {
	url := r.buildRequestURL(messageIDs)
	r.lggr.Debugw("REST reader calling token verifier", "url", url)

	// Create HTTP request
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Accept", jsonContentType)
	req.Header.Set("User-Agent", userAgent)

	// Execute HTTP request
	response, err := r.httpClient.Do(req)
	if err != nil {
		r.lggr.Errorw("REST reader HTTP request failed", "url", url, "error", err)
		return nil, fmt.Errorf("failed to execute request: %w", err)
	}
	defer closeHTTPResponse(response)

	if response.StatusCode == http.StatusNotFound {
		r.lggr.Debugw("REST reader 404 (no results), returning empty map", "url", url)
		return make(map[protocol.Bytes32]protocol.VerifierResult), nil
	}

	if response.StatusCode != http.StatusOK {
		r.lggr.Errorw("REST reader unexpected status", "url", url, "status", response.StatusCode)
		return nil, fmt.Errorf("unexpected status code: %d", response.StatusCode)
	}

	body, err := readLimitedBody(response.Body, r.maxResponseBytes)
	if err != nil {
		if errors.Is(err, ErrResponseTooLarge) {
			r.lggr.Warnw("REST reader response exceeded size limit", "url", url, "limitBytes", r.maxResponseBytes)
		}
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	var queryResponses v1.VerifierResultsResponse
	if err := json.Unmarshal(body, &queryResponses); err != nil {
		r.lggr.Errorw("REST reader parse failed", "url", url, "body", string(body), "error", err)
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	return queryResponses.ToVerifierResults()
}

// buildRequestURL constructs the URL for fetching CCV data.
func (r *restReader) buildRequestURL(messageIDs []protocol.Bytes32) string {
	messageIDStrings := make([]string, 0, len(messageIDs))
	for _, id := range messageIDs {
		messageIDStrings = append(messageIDStrings, id.String())
	}

	queryParams := strings.Join(messageIDStrings, "&messageID=")
	return fmt.Sprintf("%s/verifications?messageID=%s", r.baseURL, queryParams)
}

// readLimitedBody reads up to maxBytes from r. maxBytes must be positive.
// If the body exceeds maxBytes, ErrResponseTooLarge is returned.
// The caller is responsible for closing the underlying reader.
func readLimitedBody(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("maxBytes must be positive, got %d", maxBytes)
	}
	lr := io.LimitReader(r, int64(maxBytes+1))
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if len(b) > maxBytes {
		return nil, ErrResponseTooLarge
	}
	return b, nil
}

// closeHTTPResponse safely closes the HTTP response body.
func closeHTTPResponse(response *http.Response) {
	if response != nil && response.Body != nil {
		_ = response.Body.Close()
	}
}
