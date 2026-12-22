package health

import (
	"errors"
	"net/http"
	"sync/atomic"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"

	"github.com/smartcontractkit/chainlink-ccv/protocol"
)

var _ protocol.HealthReporter = (*ObservedServer)(nil)

// ObservedServer is an HTTP server that reports a listen failure as NotReady.
// Register it with WithCriticality to downgrade that to Degraded.
type ObservedServer struct {
	*http.Server
	lggr    logger.Logger
	failure atomic.Value
}

func NewObservedServer(lggr logger.Logger, srv *http.Server) *ObservedServer {
	return &ObservedServer{Server: srv, lggr: lggr}
}

// Start runs ListenAndServe in a goroutine. The caller owns Shutdown.
func (s *ObservedServer) Start() {
	go func() {
		s.lggr.Infow("HTTP server starting", "address", s.Addr)
		if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.failure.Store(err)
			s.lggr.Errorw("HTTP server error", "error", err)
		}
	}()
}

func (*ObservedServer) Name() string { return "app.HTTPServer" }

func (s *ObservedServer) Ready() error {
	if err, ok := s.failure.Load().(error); ok {
		return err
	}
	return nil
}

func (s *ObservedServer) HealthReport() map[string]error {
	return map[string]error{s.Name(): s.Ready()}
}

// WithCriticality returns r unchanged for NotReady. For Degraded, r's Ready error reports as
// Degraded instead, joined with r's own Degraded error if it has one.
func WithCriticality(r protocol.HealthReporter, onFailure ReadinessStatus) protocol.HealthReporter {
	if onFailure == Degraded {
		return degradedOnly{r}
	}
	return r
}

type degradedOnly struct{ protocol.HealthReporter }

func (degradedOnly) Ready() error { return nil }

func (d degradedOnly) Degraded() error {
	var own error
	if dr, ok := d.HealthReporter.(DegradedReporter); ok {
		own = dr.Degraded()
	}
	return errors.Join(d.HealthReporter.Ready(), own)
}
