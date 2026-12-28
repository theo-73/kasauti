package control

import (
	"sync"
	"time"
)

const (
	MaxMessagesPerSec = 20
	MaxBadSigPerSec   = 20
	MaxReassignments  = 2
	DefaultStepLimit  = 30 * time.Second
	DefaultOfferLimit = 5 * time.Second
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter implements a thread-safe per-key token bucket rate limiter.
type Limiter struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	keys  map[string]*bucket
}

// NewLimiter returns a Limiter allowing rate events/sec with burst capacity.
func NewLimiter(rate, burst float64) *Limiter {
	return &Limiter{
		rate:  rate,
		burst: burst,
		keys:  make(map[string]*bucket),
	}
}

// Allow consumes one token for key at time now, returning false when rate-limited.
func (l *Limiter) Allow(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.keys) > 1024 {
		cutoff := now.Add(-10 * time.Second)
		for k, b := range l.keys {
			if b.last.Before(cutoff) {
				delete(l.keys, k)
			}
		}
	}

	b, ok := l.keys[key]
	if !ok {
		l.keys[key] = &bucket{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// StopState tracks operator stops. Callers must hold the hub mutex so stop checks
// happen atomically inside the same lock that commits results.
type StopState struct {
	All    bool
	Agents map[string]bool
	Tasks  map[string]bool
}

// NewStopState creates an empty StopState.
func NewStopState() *StopState {
	return &StopState{
		Agents: make(map[string]bool),
		Tasks:  make(map[string]bool),
	}
}

func (s *StopState) StopAll() {
	s.All = true
}

func (s *StopState) StopAgent(id string) {
	s.Agents[id] = true
}

func (s *StopState) StopTask(id string) {
	s.Tasks[id] = true
}

func (s *StopState) IsAgentStopped(id string) bool {
	return s.All || s.Agents[id]
}

func (s *StopState) IsTaskStopped(id string) bool {
	return s.All || s.Tasks[id]
}
