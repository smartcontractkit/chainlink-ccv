package health

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"

	"github.com/smartcontractkit/chainlink-ccv/protocol"
)

// Manager coordinates health checks across multiple components.
type Manager struct {
	initial    []protocol.HealthReporter
	components []protocol.HealthReporter
	lggr       logger.Logger
	mu         sync.RWMutex
}

// NewManager keeps the initial reporters across job restarts.
func NewManager(lggr logger.Logger, initial ...protocol.HealthReporter) *Manager {
	return &Manager{lggr: lggr, initial: slices.Clone(initial), components: slices.Clone(initial)}
}

// Reset waits for running checks and drops reporters added since construction.
func (m *Manager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.components = slices.Clone(m.initial)
}

// Register adds a component to be monitored for health checks. Names key the /health entries, so a
// component registered twice would be listed twice and give any name-keyed metric two writers; the
// later registration wins and the duplicate is logged, because it is a wiring mistake.
func (m *Manager) Register(component protocol.HealthReporter) {
	m.mu.Lock()
	defer m.mu.Unlock()

	for i, existing := range m.components {
		if existing.Name() != component.Name() {
			continue
		}
		m.lggr.Warnw("Replacing a health component with a duplicate name",
			"name", component.Name(),
			"existing", fmt.Sprintf("%T", existing),
			"replacement", fmt.Sprintf("%T", component),
		)
		m.components[i] = component
		return
	}
	m.components = append(m.components, component)
}

// CheckLiveness returns the basic liveness status of the service.
func (m *Manager) CheckLiveness(ctx context.Context) LivenessResponse {
	return NewAliveResponse()
}

// CheckReadiness aggregates health status from all registered components.
func (m *Manager) CheckReadiness(ctx context.Context) ReadinessResponse {
	m.mu.RLock()
	defer m.mu.RUnlock()

	results := make([]ServicesHealth, 0, len(m.components))
	for _, component := range m.components {
		results = append(results, CheckServiceHealth(component))
	}

	return NewReadinessResponse(results)
}

// StartPeriodicHealthLogging blocks and periodically logs the health status
// of all registered components until the context is canceled.
func (m *Manager) StartPeriodicHealthLogging(ctx context.Context, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			response := m.CheckReadiness(ctx)

			componentStatus := make(map[string]string)
			for _, svc := range response.Services {
				status := "healthy"
				if svc.Error != "" {
					status = svc.Error
				}
				componentStatus[svc.Name] = status
			}

			logFn := m.lggr.Debugw
			if response.Status != Ready {
				logFn = m.lggr.Warnw
			}

			// SERVICE LOG (status): periodic health summary; Debug when healthy, Warn otherwise.
			logFn("Service health summary",
				protocol.LogTypeKey, protocol.LogTypeServiceStatus,
				"overall_status", response.Status,
				"components", componentStatus,
			)
		case <-ctx.Done():
			return nil
		}
	}
}
