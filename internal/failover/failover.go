package failover

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/Swebersmith/WARP-Manager/internal/config"
	"github.com/Swebersmith/WARP-Manager/internal/logging"
)

// HealthChecker probes whether the currently active WARP proxy is healthy.
type HealthChecker func(ctx context.Context, addr, username, password string) error

// ModeApplier applies a routing change to Hysteria2 (either fallback direct, fallback block, or restored mode).
type ModeApplier func(ctx context.Context, mode config.RoutingMode, failoverBlock bool) error

// Manager monitors WARP egress health and executes cooldown-protected failover and recovery.
// Failover is DISABLED by default until explicitly enabled by the user.
type Manager struct {
	mu      sync.Mutex
	store   *config.Store
	logs    *logging.Store
	checker HealthChecker
	applier ModeApplier
	nowFn   func() time.Time
	cancel  context.CancelFunc
}

// NewManager creates a failover controller.
func NewManager(store *config.Store, logs *logging.Store, checker HealthChecker, applier ModeApplier) *Manager {
	return &Manager{
		store:   store,
		logs:    logs,
		checker: checker,
		applier: applier,
		nowFn:   func() time.Time { return time.Now().UTC() },
	}
}

// Start launches the background health check loop.
func (m *Manager) Start(parent context.Context) {
	m.mu.Lock()
	if m.cancel != nil {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parent)
	m.cancel = cancel
	m.mu.Unlock()

	go m.loop(ctx)
}

// Stop terminates the background health check loop.
func (m *Manager) Stop() {
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	m.mu.Unlock()
}

func (m *Manager) loop(ctx context.Context) {
	for {
		st := m.store.Get()
		interval := time.Duration(st.Failover.CheckIntervalSec) * time.Second
		if interval < 10*time.Second {
			interval = 30 * time.Second
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}

		_ = m.Step(ctx)
	}
}

// Step executes a single health check evaluation cycle. Exported for deterministic unit testing.
func (m *Manager) Step(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := m.store.Get()
	cfg := st.Failover
	if !cfg.Enabled {
		return nil
	}
	if st.WARPImpl == config.ImplNone {
		return nil
	}
	if st.RoutingMode == config.ModeDirect && !st.FailoverState.InFailover {
		return nil
	}

	port := st.PortForImpl(st.WARPImpl)
	if port == 0 {
		return nil
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	var user, pass string
	if st.WARPImpl == config.ImplUsqueSocks || st.WARPImpl == config.ImplUsqueL4 {
		user = st.Usque.Username
		pass = st.Usque.Password
	}
	err := m.checker(checkCtx, addr, user, pass)
	cancel()

	now := m.nowFn()
	rt := st.FailoverState
	rt.LastCheckAt = now

	if err != nil {
		rt.ConsecutiveFails++
		rt.ConsecutivePasses = 0
		rt.LastError = err.Error()

		// Trigger failover if threshold reached, not already in failover, and outside cooldown.
		if !rt.InFailover && rt.ConsecutiveFails >= cfg.FailureThreshold && m.cooldownElapsed(rt, cfg, now) {
			prevMode := st.RoutingMode
			var applyErr error
			if cfg.Action == config.FailoverBlock {
				applyErr = m.applier(ctx, prevMode, true)
			} else {
				applyErr = m.applier(ctx, config.ModeDirect, false)
			}
			if applyErr != nil {
				rt.LastError = fmt.Sprintf("failover apply failed: %v", applyErr)
				m.logs.Add(logging.SourceFailover, logging.LevelError, "failover-apply", rt.LastError)
			} else {
				rt.InFailover = true
				rt.PreviousMode = prevMode
				rt.LastSwitchAt = now
				m.logs.Add(logging.SourceFailover, logging.LevelWarn, "failover-triggered",
					fmt.Sprintf("WARP failed %d checks (%v); activated fallback policy=%s (previous mode=%s)",
						rt.ConsecutiveFails, err, cfg.Action, prevMode))
			}
		}
	} else {
		rt.ConsecutivePasses++
		rt.ConsecutiveFails = 0
		rt.LastError = ""

		// Trigger auto-recovery if in failover, auto-recover enabled, threshold reached, and outside cooldown.
		if rt.InFailover && cfg.AutoRecover && rt.ConsecutivePasses >= cfg.RecoveryThreshold && m.cooldownElapsed(rt, cfg, now) {
			restoreMode := rt.PreviousMode
			if restoreMode == "" || restoreMode == config.ModeDirect {
				restoreMode = config.ModeSmart
			}
			if applyErr := m.applier(ctx, restoreMode, false); applyErr != nil {
				rt.LastError = fmt.Sprintf("recovery apply failed: %v", applyErr)
				m.logs.Add(logging.SourceFailover, logging.LevelError, "failover-recover", rt.LastError)
			} else {
				rt.InFailover = false
				rt.LastSwitchAt = now
				rt.PreviousMode = ""
				m.logs.Add(logging.SourceFailover, logging.LevelInfo, "failover-recovered",
					fmt.Sprintf("WARP passed %d consecutive checks; restored routing mode=%s", rt.ConsecutivePasses, restoreMode))
			}
		}
	}

	return m.store.Update(func(s *config.AppState) error {
		s.FailoverState = rt
		if rt.InFailover && cfg.Action == config.FailoverDirect {
			s.RoutingMode = config.ModeDirect
		} else if !rt.InFailover && st.FailoverState.InFailover && rt.LastSwitchAt.Equal(now) {
			restoreMode := st.FailoverState.PreviousMode
			if restoreMode != "" {
				s.RoutingMode = restoreMode
			}
		}
		return nil
	})
}

func (m *Manager) cooldownElapsed(rt config.FailoverRuntime, cfg config.FailoverConfig, now time.Time) bool {
	if rt.LastSwitchAt.IsZero() {
		return true
	}
	cd := time.Duration(cfg.CooldownSec) * time.Second
	if cd <= 0 {
		cd = 60 * time.Second
	}
	return now.Sub(rt.LastSwitchAt) >= cd
}
