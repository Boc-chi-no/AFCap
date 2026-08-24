package service

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"afcap/model"
	"afcap/setting"
	"afcap/store"
)

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

func newTestSentinel(t *testing.T) *Sentinel {
	t.Helper()
	bs, err := store.NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("NewBadgerStore: %v", err)
	}
	t.Cleanup(func() { bs.Close() })
	ps := store.NewPayloadStore(bs)

	cfg := model.AutoDifficultyConfig{
		Enabled:            true,
		PenaltyTTL:         3600,
		PenaltyMaxLevel:    4,
		ServerLoadConnHigh: 100,
		ServerLoadRPSHigh:  50,
		HeaderCheck:        true,
		IPPenalty:          true,
	}
	return NewSentinel(ps, cfg)
}

func browserRequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/challenge", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("Connection", "keep-alive")
	return req
}

func botRequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/challenge", nil)
	// No headers at all — typical of a raw script.
	return req
}

func suspiciousUARequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/challenge", nil)
	req.Header.Set("User-Agent", "python-requests/2.28.0")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("Connection", "keep-alive")
	return req
}

// ─────────────────────────────────────────────────────────────────────────────
// Header risk tests
// ─────────────────────────────────────────────────────────────────────────────

func TestCheckHeaderRisk_Browser(t *testing.T) {
	s := newTestSentinel(t)
	risk := s.checkHeaderRisk(browserRequest())
	if risk != 0 {
		t.Errorf("expected risk=0 for a normal browser request, got %d", risk)
	}
}

func TestCheckHeaderRisk_Bot(t *testing.T) {
	s := newTestSentinel(t)
	risk := s.checkHeaderRisk(botRequest())
	if risk < 3 {
		t.Errorf("expected risk>=3 for a request with no headers, got %d", risk)
	}
}

func TestCheckHeaderRisk_SuspiciousUA(t *testing.T) {
	s := newTestSentinel(t)
	risk := s.checkHeaderRisk(suspiciousUARequest())
	if risk < 2 {
		t.Errorf("expected risk>=2 for python-requests UA, got %d", risk)
	}
}

func TestCheckHeaderRisk_ShortUA(t *testing.T) {
	s := newTestSentinel(t)
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("User-Agent", "short")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Connection", "keep-alive")
	risk := s.checkHeaderRisk(req)
	if risk < 1 {
		t.Errorf("expected risk>=1 for short User-Agent, got %d", risk)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Penalty system tests
// ─────────────────────────────────────────────────────────────────────────────

func TestRecordPenalty_Increments(t *testing.T) {
	s := newTestSentinel(t)
	ip := "192.168.1.1"

	// Initially zero.
	if lvl := s.GetPenaltyLevel(ip); lvl != 0 {
		t.Fatalf("expected initial penalty level 0, got %d", lvl)
	}

	// Record first penalty.
	s.RecordPenalty(ip, "test_reason_1")
	if lvl := s.GetPenaltyLevel(ip); lvl != 1 {
		t.Errorf("expected level 1 after first penalty, got %d", lvl)
	}

	// Record second penalty.
	s.RecordPenalty(ip, "test_reason_2")
	if lvl := s.GetPenaltyLevel(ip); lvl != 2 {
		t.Errorf("expected level 2 after second penalty, got %d", lvl)
	}
}

func TestRecordPenalty_CapsAtMax(t *testing.T) {
	s := newTestSentinel(t)
	ip := "10.0.0.1"

	// Record more penalties than the max level.
	for i := 0; i < s.config.PenaltyMaxLevel+3; i++ {
		s.RecordPenalty(ip, "overflow_test")
	}

	if lvl := s.GetPenaltyLevel(ip); lvl != s.config.PenaltyMaxLevel {
		t.Errorf("expected level capped at %d, got %d", s.config.PenaltyMaxLevel, lvl)
	}
}

func TestRecordPenalty_DifferentIPs(t *testing.T) {
	s := newTestSentinel(t)

	s.RecordPenalty("1.1.1.1", "reason")
	s.RecordPenalty("1.1.1.1", "reason")
	s.RecordPenalty("2.2.2.2", "reason")

	if lvl := s.GetPenaltyLevel("1.1.1.1"); lvl != 2 {
		t.Errorf("IP 1.1.1.1: expected level 2, got %d", lvl)
	}
	if lvl := s.GetPenaltyLevel("2.2.2.2"); lvl != 1 {
		t.Errorf("IP 2.2.2.2: expected level 1, got %d", lvl)
	}
}

func TestRecordPenalty_DisabledSentinel(t *testing.T) {
	s := newTestSentinel(t)
	s.config.Enabled = false

	s.RecordPenalty("3.3.3.3", "should_not_record")
	if lvl := s.GetPenaltyLevel("3.3.3.3"); lvl != 0 {
		t.Errorf("disabled sentinel: expected level 0, got %d", lvl)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Server load tracking tests
// ─────────────────────────────────────────────────────────────────────────────

func TestServerLoad_ActiveConns(t *testing.T) {
	s := newTestSentinel(t)

	if c := s.GetActiveConns(); c != 0 {
		t.Fatalf("expected 0 active conns, got %d", c)
	}

	s.TrackRequestStart()
	s.TrackRequestStart()
	s.TrackRequestStart()
	if c := s.GetActiveConns(); c != 3 {
		t.Errorf("expected 3 active conns, got %d", c)
	}

	s.TrackRequestEnd()
	if c := s.GetActiveConns(); c != 2 {
		t.Errorf("expected 2 active conns after one end, got %d", c)
	}
}

func TestServerLoad_RPS(t *testing.T) {
	s := newTestSentinel(t)

	// Track 600 requests in the current minute bucket.
	for i := 0; i < 600; i++ {
		s.TrackRequestStart()
	}

	rps := s.GetRPS()
	if rps < 9.9 { // 600/60 = 10
		t.Errorf("expected RPS ≈ 10, got %.1f", rps)
	}

	// Reset and verify RPS goes to zero.
	s.ResetRPSBucket()
	if rps := s.GetRPS(); rps != 0 {
		t.Errorf("expected RPS = 0 after reset, got %.1f", rps)
	}
}

func TestServerLoad_StartRPSResetLoop(t *testing.T) {
	s := newTestSentinel(t)

	// Track some requests.
	for i := 0; i < 100; i++ {
		s.TrackRequestStart()
	}
	if s.GetRPS() == 0 {
		t.Fatal("expected non-zero RPS before reset")
	}

	// Start the reset loop with a very short interval.
	stop := s.StartRPSResetLoop(50 * time.Millisecond)
	defer stop()

	// Wait for at least one reset.
	time.Sleep(150 * time.Millisecond)

	if rps := s.GetRPS(); rps != 0 {
		t.Errorf("expected RPS = 0 after auto-reset, got %.1f", rps)
	}
}

func TestCheckServerLoad_NormalLoad(t *testing.T) {
	s := newTestSentinel(t)
	// No load → should return 0.
	if lvl := s.checkServerLoad(); lvl != 0 {
		t.Errorf("expected load level 0 for no traffic, got %d", lvl)
	}
}

func TestCheckServerLoad_HighConns(t *testing.T) {
	s := newTestSentinel(t)
	// Simulate active connections above threshold.
	for i := 0; i < s.config.ServerLoadConnHigh+10; i++ {
		s.TrackRequestStart()
	}
	if lvl := s.checkServerLoad(); lvl != 1 {
		t.Errorf("expected load level 1 for high connections, got %d", lvl)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// AssessRisk integration tests
// ─────────────────────────────────────────────────────────────────────────────

func TestAssessRisk_DisabledSentinel(t *testing.T) {
	s := newTestSentinel(t)
	s.config.Enabled = false

	lvl, captcha := s.AssessRisk(botRequest(), "5.5.5.5")
	if lvl != 0 || captcha {
		t.Errorf("disabled sentinel: expected level=0, captcha=false; got level=%d, captcha=%v", lvl, captcha)
	}
}

func TestAssessRisk_CleanBrowser(t *testing.T) {
	s := newTestSentinel(t)

	lvl, captcha := s.AssessRisk(browserRequest(), "10.10.10.10")
	if lvl != 0 {
		t.Errorf("clean browser: expected level=0, got %d", lvl)
	}
	if captcha {
		t.Error("clean browser: expected captcha=false")
	}
}

func TestAssessRisk_BotEscalates(t *testing.T) {
	s := newTestSentinel(t)
	ip := "10.20.30.40"

	// Bot request → header risk should escalate current request.
	lvl, captcha := s.AssessRisk(botRequest(), ip)
	if lvl < 3 {
		t.Errorf("bot request: expected level>=3, got %d", lvl)
	}
	if !captcha {
		t.Error("bot request: expected captcha=true")
	}

	// Header risk records persistent penalty for the IP.
	penaltyLvl := s.GetPenaltyLevel(ip)
	if penaltyLvl == 0 {
		t.Errorf("expected penalty level > 0 (header risk is persisted), got 0")
	}
}

func TestAssessRisk_PenaltyAccumulates(t *testing.T) {
	s := newTestSentinel(t)
	ip := "172.16.0.1"

	// Directly record penalties (simulating verify failures or rate limits).
	for i := 0; i < 3; i++ {
		s.RecordPenalty(ip, "verify_failed:INVALID_SOLUTION")
	}

	penaltyLvl := s.GetPenaltyLevel(ip)
	if penaltyLvl != 3 {
		t.Errorf("expected penalty level 3 after 3 recordings, got %d", penaltyLvl)
	}

	// A subsequent clean browser request should still see escalated risk
	// due to the accumulated penalty.
	lvl, captcha := s.AssessRisk(browserRequest(), ip)
	if lvl < 3 {
		t.Errorf("expected level>=3 from accumulated penalty, got %d", lvl)
	}
	if !captcha {
		t.Error("expected captcha=true from accumulated penalty")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Toggle switch tests
// ─────────────────────────────────────────────────────────────────────────────

func TestAssessRisk_HeaderCheckDisabled(t *testing.T) {
	bs, _ := store.NewBadgerStore("", true)
	defer bs.Close()
	ps := store.NewPayloadStore(bs)

	cfg := model.AutoDifficultyConfig{
		Enabled:            true,
		PenaltyTTL:         3600,
		PenaltyMaxLevel:    4,
		ServerLoadConnHigh: 100,
		ServerLoadRPSHigh:  50,
		HeaderCheck:        false, // disabled
		IPPenalty:          true,
	}
	s := NewSentinel(ps, cfg)

	// Bot request with no headers → header risk should be skipped.
	lvl, captcha := s.AssessRisk(botRequest(), "6.6.6.6")
	if lvl != 0 {
		t.Errorf("header check disabled: expected level=0, got %d", lvl)
	}
	if captcha {
		t.Error("header check disabled: expected captcha=false")
	}
}

func TestRecordPenalty_PenaltyDisabled(t *testing.T) {
	bs, _ := store.NewBadgerStore("", true)
	defer bs.Close()
	ps := store.NewPayloadStore(bs)

	cfg := model.AutoDifficultyConfig{
		Enabled:            true,
		PenaltyTTL:         3600,
		PenaltyMaxLevel:    4,
		ServerLoadConnHigh: 100,
		ServerLoadRPSHigh:  50,
		HeaderCheck:        true,
		IPPenalty:          false, // disabled
	}
	s := NewSentinel(ps, cfg)

	s.RecordPenalty("7.7.7.7", "should_not_record")
	if lvl := s.GetPenaltyLevel("7.7.7.7"); lvl != 0 {
		t.Errorf("penalty disabled: expected level 0, got %d", lvl)
	}
}

func TestNewSentinel_BothAbsentDefaultsToEnabled(t *testing.T) {
	bs, _ := store.NewBadgerStore("", true)
	defer bs.Close()
	ps := store.NewPayloadStore(bs)

	// Both fields are false (zero value) → should default to true.
	cfg := model.AutoDifficultyConfig{
		Enabled:            true,
		PenaltyTTL:         3600,
		PenaltyMaxLevel:    4,
		ServerLoadConnHigh: 100,
		ServerLoadRPSHigh:  50,
	}
	s := NewSentinel(ps, cfg)

	if !s.headerCheck {
		t.Error("expected headerCheck to default to true")
	}
	if !s.penaltyEnabled {
		t.Error("expected penaltyEnabled to default to true")
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Integration with ChallengeService (end-to-end)
// ─────────────────────────────────────────────────────────────────────────────

func TestGenerateChallenge_WithSentinel(t *testing.T) {
	setupTestConfig()
	// Sentinel fields are now part of AutoDifficultyConfig.
	setting.Cfg.AutoDifficulty.Enabled = true
	setting.Cfg.AutoDifficulty.PenaltyTTL = 3600
	setting.Cfg.AutoDifficulty.PenaltyMaxLevel = 4
	setting.Cfg.AutoDifficulty.ServerLoadConnHigh = 100
	setting.Cfg.AutoDifficulty.ServerLoadRPSHigh = 50
	setting.Cfg.AutoDifficulty.HeaderCheck = true
	setting.Cfg.AutoDifficulty.IPPenalty = true

	bs, err := store.NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("NewBadgerStore: %v", err)
	}
	defer bs.Close()
	ps := store.NewPayloadStore(bs)

	sentinel := NewSentinel(ps, setting.Cfg.AutoDifficulty)
	captchaSvc := NewCaptchaService(ps)
	cs := NewChallengeService(captchaSvc, ps, sentinel)

	// Minimal human HIS to avoid the "missing HIS = bot" rule.
	humanHIS := &model.HISPayload{
		Pointer: humanPointer(), Scroll: humanScroll(),
		Focus: humanFocus(), MaxTouchPoints: 0, Time: 6000,
	}

	// Clean browser request → should get base difficulty (level 0).
	resp, err := cs.GenerateChallenge(map[string]string{}, "10.50.50.50", browserRequest(), humanHIS)
	if err != nil {
		t.Fatalf("GenerateChallenge error: %v", err)
	}
	if resp.CodeChallenge != nil {
		t.Error("clean browser: expected no captcha")
	}

	// Bot request → should get escalated difficulty + captcha.
	resp, err = cs.GenerateChallenge(map[string]string{}, "10.50.50.51", botRequest(), nil)
	if err != nil {
		t.Fatalf("GenerateChallenge error: %v", err)
	}
	if resp.CodeChallenge == nil {
		t.Error("bot request: expected captcha")
	}
}
