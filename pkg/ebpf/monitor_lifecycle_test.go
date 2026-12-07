package ebpf

import (
	"context"
	"sync"
	"testing"

	"go.uber.org/zap"
)

// ANCHOR: Single-use monitor lifecycle tests - Fix: Start succeeding during a concurrent Stop - Dec 7, 2026
// Covers the review finding that Start could slip in between Stop releasing its lock and closing
// stopChan, returning success for a monitor that was already stopping.

type lifecycleMonitor interface {
	Start(ctx context.Context) error
	Stop() error
}

func newLifecycleMonitors() map[string]func() lifecycleMonitor {
	logger := zap.NewNop()
	ps := func() *ProgramSet { return NewMockProgramSet(NewMockReader()) }
	return map[string]func() lifecycleMonitor{
		"process":    func() lifecycleMonitor { return NewProcessMonitor(ps(), logger) },
		"network":    func() lifecycleMonitor { return NewNetworkMonitor(ps(), logger, 100, nil, nil) },
		"dns":        func() lifecycleMonitor { return NewDNSMonitor(ps(), logger) },
		"file":       func() lifecycleMonitor { return NewFileMonitor(ps(), logger, 100, nil, nil) },
		"capability": func() lifecycleMonitor { return NewCapabilityMonitor(ps(), logger) },
		"tls":        func() lifecycleMonitor { return NewTLSMonitor(ps(), logger, 100) },
	}
}

// A stopped monitor has closed its program set and stop channel, so it must refuse to restart,
// and a second Stop must return an error instead of panicking on a closed channel.
func TestMonitorStartAfterStopIsRejected(t *testing.T) {
	for name, newMonitor := range newLifecycleMonitors() {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			m := newMonitor()
			if err := m.Start(ctx); err != nil {
				t.Fatalf("first Start failed: %v", err)
			}
			if err := m.Stop(); err != nil {
				t.Fatalf("Stop failed: %v", err)
			}
			if err := m.Start(ctx); err == nil {
				t.Fatal("Start after Stop succeeded; a stopped monitor must not restart")
			}
			if err := m.Stop(); err == nil {
				t.Fatal("second Stop succeeded; expected a not-started error")
			}
		})
	}
}

// Reproduces the race from the review: with the monitor running, Stop and Start run concurrently.
// Start may only fail ("already started" or "already stopped"); a nil error would mean it launched
// a loop that the in-flight Stop then terminated.
func TestMonitorStartDuringStopNeverSucceeds(t *testing.T) {
	const iterations = 200
	for name, newMonitor := range newLifecycleMonitors() {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			for i := 0; i < iterations; i++ {
				m := newMonitor()
				if err := m.Start(ctx); err != nil {
					t.Fatalf("iteration %d: initial Start failed: %v", i, err)
				}

				var wg sync.WaitGroup
				var startErr, stopErr error
				wg.Add(2)
				go func() { defer wg.Done(); stopErr = m.Stop() }()
				go func() { defer wg.Done(); startErr = m.Start(ctx) }()
				wg.Wait()

				if stopErr != nil {
					t.Fatalf("iteration %d: Stop failed: %v", i, stopErr)
				}
				if startErr == nil {
					t.Fatalf("iteration %d: Start succeeded while Stop was in progress", i)
				}
			}
		})
	}
}
