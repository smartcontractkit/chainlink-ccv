package api

import (
	"github.com/gin-gonic/gin"

	"github.com/smartcontractkit/chainlink-ccv/common/health"
	"github.com/smartcontractkit/chainlink-ccv/integration/pkg/api/middleware"
	"github.com/smartcontractkit/chainlink-ccv/protocol"
	v1 "github.com/smartcontractkit/chainlink-ccv/verifier/pkg/token/api/v1"
	verifier "github.com/smartcontractkit/chainlink-ccv/verifier/pkg/vtypes"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
)

func NewHTTPAPI(
	lggr logger.Logger,
	storage protocol.VerifierResultsAPI,
	healthReporters []protocol.HealthReporter,
	monitoring verifier.Monitoring,
	applicationReady func() bool,
) (*gin.Engine, *health.Manager) {
	router := gin.New()
	router.Use(middleware.GinLogger(lggr))
	router.Use(middleware.SecureRecovery(lggr))

	healthManager := health.NewManager(lggr)
	for _, hr := range healthReporters {
		healthManager.Register(hr)
	}
	status := health.NewHealthStatus(healthManager)
	router.GET("/health/live", status.HandleLiveness)
	router.GET("/health", status.HandleReadiness)
	router.GET("/health/ready", func(c *gin.Context) {
		response := health.ReadinessResponse{Status: health.NotReady, Services: []health.ServicesHealth{}}
		if applicationReady() {
			response.Status = health.Ready
		}
		c.JSON(response.StatusCode(), response)
	})

	v1Group := router.Group("/v1")
	// Apply metrics middleware only to v1 endpoints
	v1Group.Use(middleware.ActiveRequestsMiddleware(monitoring.Metrics(), lggr))
	// Apply rate limiting with defaults (10 req/s per IP)
	v1Group.Use(middleware.RateLimit(lggr, middleware.RateLimitConfig{
		Enabled: true,
		Period:  0, // Will use DefaultRateLimit.Period (1 second)
		Limit:   0, // Will use DefaultRateLimit.Limit (10 requests)
	}))
	verifierResultsHandler := v1.NewVerifierResultsHandler(lggr, storage)
	v1Group.GET("/verifications", verifierResultsHandler.Handle)

	return router, healthManager
}
