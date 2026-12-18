package health

import (
	"errors"
	"net/http"
	"sync/atomic"
)

type httpServerHealth struct {
	onFailure ReadinessStatus
	failure   atomic.Value
}

func (*httpServerHealth) Name() string                   { return "app.HTTPServer" }
func (*httpServerHealth) HealthReport() map[string]error { return nil }

func (h *httpServerHealth) Ready() error {
	if h.onFailure == Degraded {
		return nil
	}
	return h.err()
}

func (h *httpServerHealth) Degraded() error {
	if h.onFailure != Degraded {
		return nil
	}
	return h.err()
}

func (h *httpServerHealth) err() error {
	err, _ := h.failure.Load().(error)
	return err
}

// StartHTTPServer reports listener failures as Degraded for diagnostics or NotReady for required APIs.
// The caller owns shutdown.
func (m *Manager) StartHTTPServer(server *http.Server, onFailure ReadinessStatus) {
	h := &httpServerHealth{onFailure: onFailure}
	m.Register(h)
	go func() {
		m.lggr.Infow("HTTP server starting", "address", server.Addr)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			h.failure.Store(err)
			m.lggr.Errorw("HTTP server error", "error", err)
		}
	}()
}
