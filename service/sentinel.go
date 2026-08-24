package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"afcap/log"
	"afcap/model"
	"afcap/store"
)

// Sentinel provides multi-signal risk assessment for challenge difficulty:
//   - Header analysis: detects non-standard or incomplete browser requests
//   - Penalty system: tracks violations per IP with tier-escalation (persisted to BadgerDB)
//   - Server load monitoring: active connections + RPS via atomic counters
//
// HIS (Human Interaction Score) is intentionally skipped for now.
type Sentinel struct {
	store  *store.PayloadStore
	config model.AutoDifficultyConfig

	// Resolved feature toggles (defaults applied in NewSentinel).
	headerCheck    bool
	penaltyEnabled bool

	// ── Server load tracking (atomic, lock-free) ──
	activeConns atomic.Int64
	rpsMinute   atomic.Int64
}

// NewSentinel creates a Sentinel with the given store and configuration.
func NewSentinel(store *store.PayloadStore, config model.AutoDifficultyConfig) *Sentinel {
	headerCheck := config.HeaderCheck
	penaltyEnabled := config.IPPenalty
	// Both absent (zero value) → default to enabled for backward compatibility.
	if !headerCheck && !penaltyEnabled {
		headerCheck = true
		penaltyEnabled = true
	}
	return &Sentinel{
		store:          store,
		config:         config,
		headerCheck:    headerCheck,
		penaltyEnabled: penaltyEnabled,
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Header risk analysis
// ─────────────────────────────────────────────────────────────────────────────

// checkHeaderRisk inspects standard browser headers on the incoming request
// and returns a risk level (0 = clean … 4 = very suspicious).
//
// Typical real browsers send: User-Agent, Accept, Accept-Language,
// Accept-Encoding, Connection. Scripts and automation tools often omit
// some of these or send unusual combinations.
func (s *Sentinel) checkHeaderRisk(r *http.Request) int {
	missing := 0

	// 1. User-Agent — nearly every real browser sends this.
	ua := r.Header.Get("User-Agent")
	if ua == "" {
		missing += 2 // strong signal
	} else if len(ua) < 15 {
		missing++ // suspiciously short
	}

	// 2. Accept — standard browsers always include it.
	if r.Header.Get("Accept") == "" {
		missing++
	}

	// 3. Accept-Language — present in all major browsers.
	if r.Header.Get("Accept-Language") == "" {
		missing++
	}

	// 4. Accept-Encoding — modern browsers always send gzip/br etc.
	if r.Header.Get("Accept-Encoding") == "" {
		missing++
	}

	// 5. Connection — typically "keep-alive" or "close".
	if r.Header.Get("Connection") == "" {
		missing++
	}

	// 6. Suspicious patterns in User-Agent.
	if ua != "" {
		lower := strings.ToLower(ua)
		botKeywords := []string{
			"bot", "curl", "wget", "python", "java",
			"httpclient", "go-http", "node-fetch", "axios",
			"phantomjs", "headlesschrome",
		}
		for _, kw := range botKeywords {
			if strings.Contains(lower, kw) {
				missing += 2
				break
			}
		}
	}

	// Map missing-count → risk level.
	switch {
	case missing == 0:
		return 0
	case missing == 1:
		return 1
	case missing == 2:
		return 2
	case missing == 3:
		return 3
	default:
		return 4
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Penalty system  (persisted to BadgerDB with TTL)
// ─────────────────────────────────────────────────────────────────────────────

// PenaltyData is the JSON structure stored per-IP in BadgerDB.
type PenaltyData struct {
	Level     int   `json:"level"`
	UpdatedAt int64 `json:"updated_at"`
}

// penaltyKey returns the BadgerDB key for IP penalty data.
func penaltyKey(ip string) string {
	return "ip:penalty:" + ip
}

// RecordPenalty atomically increments the penalty level for the given IP
// and persists it to BadgerDB with a configurable TTL.
// The level is capped at config.PenaltyMaxLevel.
func (s *Sentinel) RecordPenalty(ipAddress, reason string) {
	if !s.config.Enabled {
		return
	}
	if !s.penaltyEnabled {
		return
	}

	key := penaltyKey(ipAddress)
	ttl := time.Duration(s.config.PenaltyTTL) * time.Second
	maxLevel := s.config.PenaltyMaxLevel

	// Read current penalty.
	current, err := s.getPenaltyLevel(key)
	if err != nil {
		log.ErrorPrint("Sentinel: getPenaltyLevel error for %s: %v", ipAddress, err)
		return
	}

	newLevel := current + 1
	if newLevel > maxLevel {
		newLevel = maxLevel
	}

	data := PenaltyData{Level: newLevel, UpdatedAt: time.Now().Unix()}
	b, _ := json.Marshal(data)
	if err := s.store.Badger().Set(key, b, ttl); err != nil {
		log.ErrorPrint("Sentinel: failed to record penalty for %s (%s): %v", ipAddress, reason, err)
		return
	}

	log.DebugPrint("Sentinel: penalty recorded ip=%s reason=%s level=%d", ipAddress, reason, newLevel)
}

// getPenaltyLevel reads the current penalty level for a key.
// Returns 0 if the key does not exist.
func (s *Sentinel) getPenaltyLevel(key string) (int, error) {
	data, err := s.GetPenaltyData(key)
	if err != nil {
		return 0, err
	}
	return data.Level, nil
}

// GetPenaltyData reads the full PenaltyData for a key.
// Returns zero-value PenaltyData if the key does not exist.
func (s *Sentinel) GetPenaltyData(key string) (PenaltyData, error) {
	raw, err := s.store.Badger().Get(key)
	if err != nil {
		return PenaltyData{}, nil // not found → no penalty
	}
	var pd PenaltyData
	if err := json.Unmarshal(raw, &pd); err != nil {
		return PenaltyData{}, nil
	}
	return pd, nil
}

// GetPenaltyLevel returns the current penalty level for an IP address.
func (s *Sentinel) GetPenaltyLevel(ipAddress string) int {
	lvl, _ := s.getPenaltyLevel(penaltyKey(ipAddress))
	return lvl
}

// ─────────────────────────────────────────────────────────────────────────────
// Server load tracking  (atomic counters updated by middleware)
// ─────────────────────────────────────────────────────────────────────────────

// TrackRequestStart is called by the server-load middleware on every request.
func (s *Sentinel) TrackRequestStart() {
	s.activeConns.Add(1)
	// Also bump the per-minute RPS bucket.
	s.rpsMinute.Add(1)
}

// TrackRequestEnd is called by the server-load middleware when a request finishes.
func (s *Sentinel) TrackRequestEnd() {
	s.activeConns.Add(-1)
}

// GetActiveConns returns the current number of in-flight requests.
func (s *Sentinel) GetActiveConns() int64 {
	return s.activeConns.Load()
}

// GetRPS returns the approximate requests-per-second based on the
// current 60-second rolling bucket.
func (s *Sentinel) GetRPS() float64 {
	return float64(s.rpsMinute.Load()) / 60.0
}

// ResetRPSBucket resets the per-minute RPS counter.
// Should be called periodically (e.g. every 60 seconds) by a background goroutine.
func (s *Sentinel) ResetRPSBucket() {
	s.rpsMinute.Store(0)
}

// StartRPSResetLoop starts a background goroutine that resets the RPS bucket
// every `interval` seconds. Call the returned func to stop the loop.
func (s *Sentinel) StartRPSResetLoop(interval time.Duration) func() {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				s.ResetRPSBucket()
			}
		}
	}()
	return func() { close(done) }
}

// checkServerLoad returns an additional difficulty level (0 or 1)
// based on the current server load metrics.
func (s *Sentinel) checkServerLoad() int {
	active := s.GetActiveConns()
	rps := s.GetRPS()

	connHigh := active > int64(s.config.ServerLoadConnHigh)
	rpsHigh := rps > float64(s.config.ServerLoadRPSHigh)

	if connHigh || rpsHigh {
		log.DebugPrint("Sentinel: server load high — activeConns=%d, rps=%.1f", active, rps)
		return 1
	}
	return 0
}

// ─────────────────────────────────────────────────────────────────────────────
// Combined risk assessment
// ─────────────────────────────────────────────────────────────────────────────

// AssessRisk evaluates all Sentinel signals for an incoming request and returns:
//   - additionalLevel: the difficulty tier bump from Sentinel (max of all signals)
//   - needCaptcha:     whether Sentinel signals require a captcha challenge
//
// The caller combines this with the IP-frequency-based level from DetermineLevel:
//
//	finalLevel = max(baseLevel, additionalLevel)
func (s *Sentinel) AssessRisk(r *http.Request, ipAddress string) (additionalLevel int, needCaptcha bool) {
	if !s.config.Enabled {
		return 0, false
	}

	// Signal 1: header analysis
	headerRisk := 0
	if s.headerCheck {
		headerRisk = s.checkHeaderRisk(r)
		if headerRisk > 0 {
			// Record as penalty so future requests from this IP are also affected.
			s.RecordPenalty(ipAddress, fmt.Sprintf("header_risk_%d", headerRisk))
		}
	}

	// Signal 2: persisted penalty level for this IP.
	penaltyLevel := s.GetPenaltyLevel(ipAddress)

	// Signal 3: server load (stateless, affects all IPs equally).
	loadLevel := s.checkServerLoad()

	// The additional level is the maximum across all signals.
	additionalLevel = max(headerRisk, penaltyLevel, loadLevel)

	// Captcha is required when any signal indicates elevated risk.
	needCaptcha = additionalLevel > 0

	return additionalLevel, needCaptcha
}
