package service

import (
	"os"
	"strings"
	"testing"

	"afcap/internal/altcha"
	"afcap/model"
	"afcap/setting"
	"afcap/store"
)

// ---------------------------------------------------------------------------
// Shared test infrastructure (used by all *_test.go files in this package)
// ---------------------------------------------------------------------------

func setupTestConfig() {
	setting.Cfg = model.Config{
		Altcha: model.AltchaConfig{
			HMACSecret:    "test-hmac-secret",
			HMACKeySecret: "test-key-secret",
			Algorithm:     "PBKDF2/SHA-256",
			Cost:          200,
			KeyLength:     32,
			ExpiresIn:     90,
		},
		HTTP: model.HTTPConfig{
			BaseHost: "",
			BasePath: "/",
		},
		AutoDifficulty: model.AutoDifficultyConfig{
			Enabled:             true,
			WindowShort:         60,
			WindowShortLimit:    2,
			WindowLong:          3600,
			WindowLongLimit:     14,
			Tier1Threshold:      5,
			Tier2Threshold:      14,
			Tier3Threshold:      30,
			Tier4Threshold:      60,
			Tier0CostMultiplier: 1,
			Tier1CostMultiplier: 2,
			Tier2CostMultiplier: 4,
			Tier3CostMultiplier: 8,
			Tier4CostMultiplier: 16,
			// Sentinel fields (disabled in tests by not creating a Sentinel)
			PenaltyTTL:         3600,
			PenaltyMaxLevel:    4,
			ServerLoadConnHigh: 100,
			ServerLoadRPSHigh:  50,
		},
	}
}

func initLogForTest() {
	setting.Cfg.RunMode = "dev"
	setting.Cfg.LOG.Debug = false
}

func newTestBadgerStore(t *testing.T) *store.BadgerStore {
	t.Helper()
	bs, err := store.NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("Failed to create in-memory BadgerStore: %v", err)
	}
	t.Cleanup(func() { bs.Close() })
	return bs
}

func newTestPayloadStore(t *testing.T) *store.PayloadStore {
	t.Helper()
	bs := newTestBadgerStore(t)
	return store.NewPayloadStore(bs)
}

func TestMain(m *testing.M) {
	setupTestConfig()
	initLogForTest()
	os.Exit(m.Run())
}

// ---------------------------------------------------------------------------
// GenerateHISResponse tests
// ---------------------------------------------------------------------------

func TestGenerateHISResponse_EmptyBaseHost(t *testing.T) {
	setting.Cfg.HTTP.BaseHost = ""
	setting.Cfg.HTTP.BasePath = "/"
	defer func() {
		setting.Cfg.HTTP.BaseHost = ""
		setting.Cfg.HTTP.BasePath = "/"
	}()

	ps := newTestPayloadStore(t)
	cs := NewChallengeService(nil, ps, nil)
	resp := cs.GenerateHISResponse()

	if resp.HIS == nil {
		t.Fatal("HIS should not be nil")
	}
	if strings.HasPrefix(resp.HIS.URL, "https://") {
		t.Errorf("URL should not have https:// prefix when BaseHost is empty, got: %s", resp.HIS.URL)
	}
	expected := "//v1/challenge" // BasePath "/" + hisURL "/v1/challenge"
	if resp.HIS.URL != expected {
		t.Errorf("URL = %q, want %q", resp.HIS.URL, expected)
	}
}

func TestGenerateHISResponse_WithBaseHost(t *testing.T) {
	setting.Cfg.HTTP.BaseHost = "example.com"
	setting.Cfg.HTTP.BasePath = "/"
	defer func() { setting.Cfg.HTTP.BaseHost = "" }()

	ps := newTestPayloadStore(t)
	cs := NewChallengeService(nil, ps, nil)
	resp := cs.GenerateHISResponse()

	if resp.HIS == nil {
		t.Fatal("HIS should not be nil")
	}
	if !strings.HasPrefix(resp.HIS.URL, "https://") {
		t.Errorf("URL should have https:// prefix when BaseHost is set, got: %s", resp.HIS.URL)
	}
	expected := "https://example.com//v1/challenge" // BasePath "/" + hisURL "/v1/challenge"
	if resp.HIS.URL != expected {
		t.Errorf("URL = %q, want %q", resp.HIS.URL, expected)
	}
}

// ---------------------------------------------------------------------------
// GenerateChallenge tests
// ---------------------------------------------------------------------------

func TestGenerateChallenge_AutoDifficultyOn(t *testing.T) {
	origEnabled := setting.Cfg.AutoDifficulty.Enabled
	setting.Cfg.AutoDifficulty.Enabled = true
	defer func() { setting.Cfg.AutoDifficulty.Enabled = origEnabled }()

	ps := newTestPayloadStore(t)
	captchaSvc := NewCaptchaService(ps)
	cs := NewChallengeService(captchaSvc, ps, nil)

	// Missing HIS with auto_difficulty ON is a bot signal → captcha required.
	resp, err := cs.GenerateChallenge(map[string]string{}, "10.0.0.50", nil, nil)
	if err != nil {
		t.Fatalf("GenerateChallenge failed: %v", err)
	}

	if resp.CodeChallenge == nil {
		t.Error("CodeChallenge should NOT be nil when HIS is missing (bot signal)")
	}
}

func TestGenerateChallenge_AutoOn_HighOverridesAuto(t *testing.T) {
	origEnabled := setting.Cfg.AutoDifficulty.Enabled
	setting.Cfg.AutoDifficulty.Enabled = true
	defer func() { setting.Cfg.AutoDifficulty.Enabled = origEnabled }()

	ps := newTestPayloadStore(t)
	captchaSvc := NewCaptchaService(ps)
	cs := NewChallengeService(captchaSvc, ps, nil)

	// Fresh IP with human HIS + auto ON would normally get level=0, no captcha.
	// But difficulty=high should override: force captcha + at least TIER_2 cost.
	humanHIS := &model.HISPayload{
		Pointer: humanPointer(), Scroll: humanScroll(),
		Focus: humanFocus(), MaxTouchPoints: 0, Time: 6000,
	}
	resp, err := cs.GenerateChallenge(map[string]string{"difficulty": "high"}, "10.0.0.55", nil, humanHIS)
	if err != nil {
		t.Fatalf("GenerateChallenge failed: %v", err)
	}

	if resp.CodeChallenge == nil {
		t.Fatal("CodeChallenge should be non-nil when difficulty=high, even with auto ON")
	}

	params := resp.Parameters.(altcha.ChallengeParameters)
	expectedCost := setting.Cfg.Altcha.Cost * setting.Cfg.AutoDifficulty.Tier2CostMultiplier
	if params.Cost != expectedCost {
		t.Errorf("Cost = %d, want %d (TIER_2 floor for fresh IP with difficulty=high)",
			params.Cost, expectedCost)
	}
}

func TestGenerateChallenge_AutoDifficultyOff_LegacyCaptcha(t *testing.T) {
	origEnabled := setting.Cfg.AutoDifficulty.Enabled
	setting.Cfg.AutoDifficulty.Enabled = false
	defer func() { setting.Cfg.AutoDifficulty.Enabled = origEnabled }()

	ps := newTestPayloadStore(t)
	captchaSvc := NewCaptchaService(ps)
	cs := NewChallengeService(captchaSvc, ps, nil)

	// difficulty=high must trigger captcha in legacy mode.
	resp, err := cs.GenerateChallenge(map[string]string{"difficulty": "high"}, "10.0.0.60", nil, nil)
	if err != nil {
		t.Fatalf("GenerateChallenge failed: %v", err)
	}

	// Captcha should have been generated.
	if resp.CodeChallenge == nil {
		t.Fatal("CodeChallenge should be non-nil when difficulty=high in legacy mode")
	}
	if !strings.HasPrefix(resp.CodeChallenge.Image, "data:image/jpeg;base64,") {
		t.Error("Captcha image should have base64 JPEG prefix")
	}
	if resp.CodeChallenge.Length != -1 {
		t.Errorf("Captcha answer length = %d, want -1 (not disclosed)", resp.CodeChallenge.Length)
	}

	// Legacy difficulty=high should apply TIER_2 cost multiplier.
	expectedCost := setting.Cfg.Altcha.Cost * setting.Cfg.AutoDifficulty.Tier2CostMultiplier
	params, ok := resp.Parameters.(altcha.ChallengeParameters)
	if !ok {
		t.Fatalf("Parameters type = %T, want altcha.ChallengeParameters", resp.Parameters)
	}
	if params.Cost != expectedCost {
		t.Errorf("Cost = %d, want %d (baseCost %d × TIER_2 multiplier %d)",
			params.Cost, expectedCost, setting.Cfg.Altcha.Cost, setting.Cfg.AutoDifficulty.Tier2CostMultiplier)
	}
}

func TestGenerateChallenge_LegacyHigh_EscalatesTier(t *testing.T) {
	origEnabled := setting.Cfg.AutoDifficulty.Enabled
	setting.Cfg.AutoDifficulty.Enabled = false
	defer func() { setting.Cfg.AutoDifficulty.Enabled = origEnabled }()

	ps := newTestPayloadStore(t)
	captchaSvc := NewCaptchaService(ps)
	cs := NewChallengeService(captchaSvc, ps, nil)

	baseCost := setting.Cfg.Altcha.Cost
	cfg := setting.Cfg.AutoDifficulty
	ip := "10.0.0.70"

	// Fresh IP: should get TIER_2 (minimum floor for legacy high).
	resp, err := cs.GenerateChallenge(map[string]string{"difficulty": "high"}, ip, nil, nil)
	if err != nil {
		t.Fatalf("GenerateChallenge failed: %v", err)
	}
	params := resp.Parameters.(altcha.ChallengeParameters)
	expectedCost := baseCost * cfg.Tier2CostMultiplier
	if params.Cost != expectedCost {
		t.Errorf("Fresh IP: Cost = %d, want %d (TIER_2 floor)", params.Cost, expectedCost)
	}

	// Drive the long counter past TIER_3_THRESHOLD (30) to TIER_3 territory.
	// DetermineLevel was already called once above (longCount=1).
	// We need longCount > cfg.Tier3Threshold = 30, so we need 30 more calls.
	for i := 0; i < cfg.Tier3Threshold; i++ {
		cs.GenerateChallenge(map[string]string{"difficulty": "high"}, ip, nil, nil)
	}

	// Now longCount should be cfg.Tier3Threshold+1 = 31 → TIER_3.
	resp, err = cs.GenerateChallenge(map[string]string{"difficulty": "high"}, ip, nil, nil)
	if err != nil {
		t.Fatalf("GenerateChallenge failed: %v", err)
	}
	params = resp.Parameters.(altcha.ChallengeParameters)
	expectedCost = baseCost * cfg.Tier3CostMultiplier
	if params.Cost != expectedCost {
		t.Errorf("TIER_3 IP: Cost = %d, want %d (TIER_3 at longCount=%d)",
			params.Cost, expectedCost, cfg.Tier3Threshold+2)
	}
}

// ---------------------------------------------------------------------------
// DetermineLevel tests
// ---------------------------------------------------------------------------

func TestDetermineLevel(t *testing.T) {
	origEnabled := setting.Cfg.AutoDifficulty.Enabled
	setting.Cfg.AutoDifficulty.Enabled = true
	defer func() { setting.Cfg.AutoDifficulty.Enabled = origEnabled }()

	ps := newTestPayloadStore(t)
	cs := NewChallengeService(nil, ps, nil)

	type expected struct {
		level       int
		needCaptcha bool
	}

	// Config reminder:
	//   WindowShortLimit=2, WindowLongLimit=14
	//   Tier1Threshold=5, Tier2Threshold=14
	cases := []expected{
		{0, false}, // call 1: short=1<=2, long=1<=5  -> lvl=0, no captcha
		{0, false}, // call 2: short=2<=2, long=2<=5  -> lvl=0, no captcha
		{0, true},  // call 3: short=3>2             -> lvl=0, captcha!
		{0, true},  // call 4: short=4>2             -> lvl=0, captcha
		{0, true},  // call 5: short=5>2             -> lvl=0, captcha
		{1, true},  // call 6: long=6>5 (Tier1)      -> lvl=1, captcha
	}

	ip := "192.168.1.100"
	for i, want := range cases {
		level, needCaptcha := cs.DetermineLevel(ip)
		if level != want.level || needCaptcha != want.needCaptcha {
			t.Errorf("Call %d: level=%d, needCaptcha=%v; want level=%d, needCaptcha=%v",
				i+1, level, needCaptcha, want.level, want.needCaptcha)
		}
	}

	// A different IP starts with fresh counters.
	level, needCaptcha := cs.DetermineLevel("10.0.0.1")
	if level != 0 || needCaptcha {
		t.Errorf("Different IP: level=%d, needCaptcha=%v; want level=0, needCaptcha=false",
			level, needCaptcha)
	}
}

// ---------------------------------------------------------------------------
// getTierCostMultiplier tests (unexported, same-package access)
// ---------------------------------------------------------------------------

func TestGetTierCostMultiplier(t *testing.T) {
	cfg := setting.Cfg.AutoDifficulty

	cases := []struct {
		level int
		want  int
	}{
		{0, 1},
		{1, 2},
		{2, 4},
		{3, 8},
		{4, 16},
		{-1, 1}, // default fallback
		{99, 1}, // default fallback
	}
	for _, tc := range cases {
		got := getTierCostMultiplier(cfg, tc.level)
		if got != tc.want {
			t.Errorf("getTierCostMultiplier(level=%d) = %d, want %d", tc.level, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// getDeriveKeyFunc tests (unexported, same-package access)
// ---------------------------------------------------------------------------

func TestGetDeriveKeyFunc(t *testing.T) {
	cases := []string{
		"PBKDF2/SHA-256",
		"PBKDF2/SHA-512",
		"SHA-256",
		"SHA-512",
		"scrypt",
		"argon2id",
		"unknown-algorithm", // should fall back to PBKDF2
	}
	for _, algo := range cases {
		fn := getDeriveKeyFunc(algo)
		if fn == nil {
			t.Errorf("getDeriveKeyFunc(%q) returned nil", algo)
		}
	}
}
