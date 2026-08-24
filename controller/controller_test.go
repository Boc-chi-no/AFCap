package controller

import (
	"afcap/log"
	"afcap/model"
	"afcap/service"
	"afcap/setting"
	"afcap/store"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// ---------------------------------------------------------------------------
// TestMain: one-time setup / teardown for the entire test suite.
// Initialises the log subsystem so that InfoPrint / ErrorPrint / ReqLogger
// don't panic on nil writers.
// ---------------------------------------------------------------------------

func TestMain(m *testing.M) {
	gin.SetMode(gin.TestMode)

	// Set RunMode to "dev" BEFORE calling log.InitLog() so it won't
	// redirect os.Stdout/os.Stderr to /dev/null.
	setting.Cfg.RunMode = "dev"

	tmpDir, err := os.MkdirTemp("", "afcap-test-logs-*")
	if err != nil {
		panic("failed to create temp log dir: " + err.Error())
	}

	// Change to temp dir so InitLog creates ./logs/ inside it
	origDir, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	log.InitLog()
	_ = os.Chdir(origDir)

	code := m.Run()

	log.Close()
	_ = os.Chdir(origDir) // ensure we're back
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// setupTest creates a fully-wired gin.Engine with in-memory BadgerDB,
// all controllers registered, and auto-difficulty enabled.
func setupTest(t *testing.T) (*gin.Engine, *store.PayloadStore) {
	t.Helper()
	setting.Cfg = model.Config{
		RunMode: "dev",
		Altcha: model.AltchaConfig{
			HMACSecret:    "test-secret",
			HMACKeySecret: "test-key",
			Algorithm:     "PBKDF2/SHA-256",
			Cost:          200,
			KeyLength:     32,
			ExpiresIn:     90,
		},
		HTTP: model.HTTPConfig{
			Listen:   ":3322",
			BasePath: "/",
			BaseHost: "",
		},
		HTTPLimiter: model.HTTPLimiterConfig{
			EnableLimiter: false,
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
			// Sentinel fields (disabled in tests by passing nil sentinel)
			PenaltyTTL:         3600,
			PenaltyMaxLevel:    4,
			ServerLoadConnHigh: 100,
			ServerLoadRPSHigh:  50,
		},
	}

	bs, err := store.NewBadgerStore("", true) // in-memory
	if err != nil {
		t.Fatalf("NewBadgerStore: %v", err)
	}
	ps := store.NewPayloadStore(bs)
	cs := service.NewCaptchaService(ps)

	router := gin.New()

	challengeCtrl := NewChallengeController(cs, ps, nil)
	verifyCtrl := NewVerifyController(ps, nil)
	verifySigCtrl := NewVerifySignatureController(ps)

	router.GET("/ping", Ping)
	router.GET("/v1/challenge", challengeCtrl.HandleGET)
	router.POST("/v1/challenge", challengeCtrl.HandlePOST)
	router.POST("/v1/verify", verifyCtrl.HandleVerify)
	router.POST("/v1/verify/signature", verifySigCtrl.HandleVerifySignature)

	return router, ps
}

// parseBody is a shorthand for unmarshalling a response body into a map.
func parseBody(t *testing.T, w *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to parse JSON response: %v\nbody: %s", err, w.Body.String())
	}
	return body
}

// ---------------------------------------------------------------------------
// Ping
// ---------------------------------------------------------------------------

func TestPing(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodGet, "/ping", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	body := parseBody(t, w)
	if status, ok := body["status"].(string); !ok || status != "ok" {
		t.Fatalf("expected {\"status\":\"ok\"}, got %v", body)
	}
}

// ---------------------------------------------------------------------------
// parseCustomParams  (tested indirectly via POST /v1/challenge?params.*)
// ---------------------------------------------------------------------------

func TestParseCustomParams(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/challenge?params.foo=bar&params.baz=qux", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	body := parseBody(t, w)

	params, ok := body["parameters"].(map[string]interface{})
	if !ok {
		t.Fatal("expected 'parameters' to be a JSON object")
	}
	data, ok := params["data"].(map[string]interface{})
	if !ok {
		t.Fatal("expected 'parameters.data' to be a JSON object")
	}
	if data["foo"] != "bar" {
		t.Errorf("expected data[\"foo\"] == \"bar\", got %v", data["foo"])
	}
	if data["baz"] != "qux" {
		t.Errorf("expected data[\"baz\"] == \"qux\", got %v", data["baz"])
	}
	if id, _ := data["challengeId"].(string); id == "" {
		t.Error("expected signed data.challengeId to be non-empty")
	}
}

func TestParseCustomParams_ReservedAndInvalidNamesAreIgnored(t *testing.T) {
	router, _ := setupTest(t)
	req := httptest.NewRequest(http.MethodPost, "/v1/challenge?params.challengeId=attacker&params.expire=0&params.bad.name=x&params.safe_name=ok", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}
	body := parseBody(t, w)
	data := body["parameters"].(map[string]interface{})["data"].(map[string]interface{})
	if data["safe_name"] != "ok" {
		t.Fatalf("safe custom parameter missing: %v", data)
	}
	if _, ok := data["challengeId"]; !ok {
		t.Error("signed challengeId is missing")
	}
	if _, ok := data["custom.challengeId"]; ok {
		t.Error("reserved challengeId must not replace signed challengeId")
	}
	if data["expire"] != "0" {
		t.Errorf("non-conflicting expire custom field should be preserved, got %v", data["expire"])
	}
	if _, ok := data["bad.name"]; ok {
		t.Error("invalid custom name must be ignored")
	}
	if data["challengeId"] == "attacker" || data["challengeId"] == "" {
		t.Fatalf("server-owned signed challengeId was overwritten: %v", data["challengeId"])
	}
}

func TestParseTrustedProxies(t *testing.T) {
	got, err := parseTrustedProxies("127.0.0.1, 10.0.0.0/8, ::1")
	if err != nil {
		t.Fatalf("parseTrustedProxies: %v", err)
	}
	if strings.Join(got, ",") != "127.0.0.1,10.0.0.0/8,::1" {
		t.Fatalf("unexpected proxies: %v", got)
	}
	if _, err := parseTrustedProxies("not-a-proxy"); err == nil {
		t.Fatal("invalid proxy should be rejected")
	}
	got, err = parseTrustedProxies("")
	if err != nil || got != nil {
		t.Fatalf("empty proxy list = %v, %v; want nil, nil", got, err)
	}
}

func TestRequestLimits(t *testing.T) {
	r := gin.New()
	r.Use(RequestLimits())
	r.POST("/", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	t.Run("body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", maxRequestBodyBytes+1)))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", w.Code)
		}
	})

	t.Run("query count", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/?"+strings.Repeat("a=1&", maxQueryParams)+"a=1", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusRequestURITooLong {
			t.Fatalf("status = %d, want 414", w.Code)
		}
	})
}

func TestValidHISPayloadLimits(t *testing.T) {
	if !validHISPayload(&model.HISPayload{Pointer: [][]float64{{1, 2, 3}}}) {
		t.Fatal("small HIS payload should be accepted")
	}
	tooWide := &model.HISPayload{Pointer: [][]float64{{1, 2, 3, 4, 5, 6, 7, 8, 9}}}
	if validHISPayload(tooWide) {
		t.Fatal("oversized HIS sample should be rejected")
	}
	tooMany := &model.HISPayload{Pointer: make([][]float64, 5001)}
	if validHISPayload(tooMany) {
		t.Fatal("too many HIS samples should be rejected")
	}

	malformed := []*model.HISPayload{
		{Pointer: [][]float64{{1, 2}}},
		{Scroll: [][]float64{{1}}},
		{Focus: [][]float64{{1, 2, 3}}},
		{Touch: [][]float64{{1, 2, 3, 4, 5}}},
		{MaxTouchPoints: -1},
		{Pointer: [][]float64{{1e300, 2, 3}}},
	}
	for i, payload := range malformed {
		if validHISPayload(payload) {
			t.Errorf("malformed HIS payload %d should be rejected", i)
		}
	}
}

func TestHandlePOST_RejectsMalformedHIS(t *testing.T) {
	router, _ := setupTest(t)
	body := "{\"his\":{\"focus\":[],\"maxTouchPoints\":0,\"pointer\":[[],[],[]],\"scroll\":[],\"touch\":[],\"time\":0}}"
	req := httptest.NewRequest(http.MethodPost, "/v1/challenge", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for malformed HIS, got %d", w.Code)
	}
	response := parseBody(t, w)
	if code, _ := response["code"].(string); code != "HIS_TOO_LARGE" {
		t.Errorf("expected code %q, got %q", "HIS_TOO_LARGE", code)
	}
}

// ---------------------------------------------------------------------------
// HandleGET /v1/challenge
// ---------------------------------------------------------------------------

func TestHandleGET_Challenge(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/challenge", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	body := parseBody(t, w)

	his, ok := body["his"].(map[string]interface{})
	if !ok {
		t.Fatal("expected 'his' field to be a JSON object")
	}
	urlStr, ok := his["url"].(string)
	if !ok || urlStr == "" {
		t.Fatal("expected 'his.url' to be a non-empty string")
	}

	// x-altcha-config header must be present
	if hdr := w.Header().Get("x-altcha-config"); hdr == "" {
		t.Error("expected x-altcha-config header to be set")
	}
}

// ---------------------------------------------------------------------------
// HandlePOST /v1/challenge  --  empty body
// ---------------------------------------------------------------------------

func TestHandlePOST_Challenge(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/challenge", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	body := parseBody(t, w)

	// parameters must be a JSON object
	if _, ok := body["parameters"].(map[string]interface{}); !ok {
		t.Fatal("expected 'parameters' field to be a JSON object")
	}

	// signature must be a non-empty string
	sig, ok := body["signature"].(string)
	if !ok || sig == "" {
		t.Fatal("expected 'signature' to be a non-empty string")
	}

}

// ---------------------------------------------------------------------------
// HandlePOST /v1/challenge  --  custom params via query string
// ---------------------------------------------------------------------------

func TestHandlePOST_ChallengeWithCustomParams(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/challenge?params.difficulty=high", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	body := parseBody(t, w)

	params, ok := body["parameters"].(map[string]interface{})
	if !ok {
		t.Fatal("expected 'parameters' to be a JSON object")
	}

	data, ok := params["data"].(map[string]interface{})
	if !ok {
		t.Fatal("expected 'parameters.data' to be a JSON object")
	}
	if data["difficulty"] != "high" {
		t.Errorf("expected data[\"difficulty\"] == \"high\", got %v", data["difficulty"])
	}

	// signature and level should also be present
	if _, ok := body["signature"].(string); !ok {
		t.Error("expected 'signature' to be present")
	}
}

// ---------------------------------------------------------------------------
// HandleVerify  --  empty body returns 400
// ---------------------------------------------------------------------------

func TestHandleVerify_EmptyBody(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/verify", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", w.Code)
	}

	body := parseBody(t, w)
	if code, _ := body["code"].(string); code != "MISSING_PAYLOAD" {
		t.Errorf("expected code \"MISSING_PAYLOAD\", got %q", code)
	}
}

// ---------------------------------------------------------------------------
// HandleVerify  --  valid (but unsolvable) payload returns 200 with verified=false
// ---------------------------------------------------------------------------

func TestHandleVerify_WithPayload(t *testing.T) {
	router, _ := setupTest(t)

	jsonBody := `{"payload":"dGVzdA=="}`
	req := httptest.NewRequest(http.MethodPost, "/v1/verify",
		strings.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	// The service processes the payload but cannot verify it (invalid format),
	// returning 200 with verified = false.
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	body := parseBody(t, w)
	if verified, _ := body["verified"].(bool); verified {
		t.Error("expected verified == false for an invalid payload")
	}
}

// ---------------------------------------------------------------------------
// HandleVerifySignature  --  empty body returns 400
// ---------------------------------------------------------------------------

func TestHandleVerifySignature_EmptyBody(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/verify/signature",
		strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", w.Code)
	}

	body := parseBody(t, w)
	if code, _ := body["code"].(string); code != "MISSING_PAYLOAD" {
		t.Errorf("expected code \"MISSING_PAYLOAD\", got %q", code)
	}
}

// ---------------------------------------------------------------------------
// HandleVerifySignature  --  {"payload": null} returns 400
// ---------------------------------------------------------------------------

func TestHandleVerifySignature_NullPayload(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/verify/signature",
		strings.NewReader(`{"payload":null}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", w.Code)
	}

	body := parseBody(t, w)
	if code, _ := body["code"].(string); code != "MISSING_PAYLOAD" {
		t.Errorf("expected code \"MISSING_PAYLOAD\", got %q", code)
	}
}

// ---------------------------------------------------------------------------
// HandleVerifySignature  --  valid base64 payload returns 200 (verified=false)
// ---------------------------------------------------------------------------

func TestHandleVerifySignature_WithPayload(t *testing.T) {
	router, _ := setupTest(t)

	// base64("{"test":"value"}") == eyJ0ZXN0IjoidmFsdWUifQ==
	jsonBody := `{"payload":"eyJ0ZXN0IjoidmFsdWUifQ=="}`
	req := httptest.NewRequest(http.MethodPost, "/v1/verify/signature",
		strings.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	// The service processes the payload but cannot verify the fake signature,
	// so it returns 200 with verified == false.
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	body := parseBody(t, w)
	if verified, _ := body["verified"].(bool); verified {
		t.Error("expected verified == false for a fake payload")
	}
}

// ---------------------------------------------------------------------------
// NewLimiter  --  rate=1, burst=1: third rapid request must get 429
// ---------------------------------------------------------------------------

func TestNewLimiter(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	// rate=1 token/sec, burst=1, timeout=1 ms
	r.Use(NewLimiter(rate.Limit(1), 1, 1*time.Millisecond, nil))
	r.GET("/limited", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	successCount := 0
	limitedCount := 0

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/limited", nil)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)

		switch w.Code {
		case http.StatusOK:
			successCount++
		case http.StatusTooManyRequests:
			limitedCount++
		default:
			t.Errorf("request %d: unexpected status %d", i+1, w.Code)
		}
	}

	if successCount < 1 {
		t.Error("expected at least one successful request")
	}
	if limitedCount < 1 {
		t.Error("expected at least one rate-limited (429) response")
	}

	t.Logf("success=%d, limited=%d (out of 3 rapid requests)", successCount, limitedCount)
}

// ---------------------------------------------------------------------------
// LooseCORS  --  OPTIONS preflight returns 204
// ---------------------------------------------------------------------------

func TestLooseCORS_Options(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(LooseCORS())
	r.GET("/cors-test", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	req := httptest.NewRequest(http.MethodOptions, "/cors-test", nil)
	req.Header.Set("Origin", "http://example.com")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Fatalf("expected status 204 for OPTIONS, got %d", w.Code)
	}

	if hdr := w.Header().Get("Access-Control-Allow-Origin"); hdr != "*" {
		t.Errorf("expected Access-Control-Allow-Origin: *, got %q", hdr)
	}
	if hdr := w.Header().Get("Access-Control-Allow-Methods"); hdr == "" {
		t.Error("expected Access-Control-Allow-Methods header to be set")
	}
	if hdr := w.Header().Get("Access-Control-Allow-Headers"); hdr == "" {
		t.Error("expected Access-Control-Allow-Headers header to be set")
	}
	if hdr := w.Header().Get("Access-Control-Allow-Credentials"); hdr != "true" {
		t.Errorf("expected Access-Control-Allow-Credentials: true, got %q", hdr)
	}
}

// ---------------------------------------------------------------------------
// LooseCORS  --  GET with Origin header gets CORS response headers
// ---------------------------------------------------------------------------

func TestLooseCORS_GetWithOrigin(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(LooseCORS())
	r.GET("/cors-get", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	req := httptest.NewRequest(http.MethodGet, "/cors-get", nil)
	req.Header.Set("Origin", "http://example.com")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	if hdr := w.Header().Get("Access-Control-Allow-Origin"); hdr != "*" {
		t.Errorf("expected Access-Control-Allow-Origin: *, got %q", hdr)
	}
	if hdr := w.Header().Get("Access-Control-Expose-Headers"); hdr == "" {
		t.Error("expected Access-Control-Expose-Headers to be set")
	}
}

// ---------------------------------------------------------------------------
// LooseCORS  --  request WITHOUT Origin header must NOT get CORS headers
// ---------------------------------------------------------------------------

func TestLooseCORS_NoOrigin(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(LooseCORS())
	r.GET("/cors-noorigin", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	req := httptest.NewRequest(http.MethodGet, "/cors-noorigin", nil)
	// No Origin header set
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	if hdr := w.Header().Get("Access-Control-Allow-Origin"); hdr != "" {
		t.Errorf("expected no Access-Control-Allow-Origin header without Origin, got %q", hdr)
	}
}

// ---------------------------------------------------------------------------
// ReqLogger  --  middleware does not block requests, returns correct status
// ---------------------------------------------------------------------------

func TestReqLogger(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(ReqLogger())
	r.GET("/logger-test", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"message": "hello"})
	})

	req := httptest.NewRequest(http.MethodGet, "/logger-test", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	body := parseBody(t, w)
	if msg, _ := body["message"].(string); msg != "hello" {
		t.Errorf("expected message \"hello\", got %q", msg)
	}
}

// ---------------------------------------------------------------------------
// ReqLogger  --  404 responses also pass through the middleware correctly
// ---------------------------------------------------------------------------

func TestReqLogger_NotFound(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(ReqLogger())
	// No routes registered except the middleware

	req := httptest.NewRequest(http.MethodGet, "/nonexistent", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("expected status 404, got %d", w.Code)
	}
}

// ---------------------------------------------------------------------------
// Altcha config header  --  setAltchaConfigHeader sets x-altcha-config
// ---------------------------------------------------------------------------

func TestAltchaConfigHeader(t *testing.T) {
	router, _ := setupTest(t)

	// Both GET and POST should set the header
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/v1/challenge", nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		hdr := w.Header().Get("x-altcha-config")
		if hdr == "" {
			t.Errorf("%s /v1/challenge: expected x-altcha-config header to be set", method)
			continue
		}

		var cfg map[string]interface{}
		if err := json.Unmarshal([]byte(hdr), &cfg); err != nil {
			t.Errorf("%s: x-altcha-config is not valid JSON: %v", method, err)
			continue
		}

		verifyURL, ok := cfg["verifyurl"].(string)
		if !ok || verifyURL == "" {
			t.Errorf("%s: expected verifyurl to be a non-empty string", method)
		}
	}
}

// ---------------------------------------------------------------------------
// HandleGET vs HandlePOST  --  GET returns HIS, POST returns challenge data
// ---------------------------------------------------------------------------

func TestGET_vs_POST_Challenge(t *testing.T) {
	router, _ := setupTest(t)

	// GET should have "his" but not "parameters"
	getReq := httptest.NewRequest(http.MethodGet, "/v1/challenge", nil)
	getW := httptest.NewRecorder()
	router.ServeHTTP(getW, getReq)

	getBody := parseBody(t, getW)
	if getBody["his"] == nil {
		t.Error("GET: expected 'his' field")
	}
	// GET returns empty string for parameters/signature (not null in JSON)
	if sig, _ := getBody["signature"].(string); sig != "" {
		t.Error("GET: expected 'signature' to be empty")
	}

	// POST should have "parameters" and "signature" but not "his"
	postReq := httptest.NewRequest(http.MethodPost, "/v1/challenge", nil)
	postW := httptest.NewRecorder()
	router.ServeHTTP(postW, postReq)

	postBody := parseBody(t, postW)
	if postBody["parameters"] == nil {
		t.Error("POST: expected 'parameters' field")
	}
	if _, ok := postBody["signature"].(string); !ok {
		t.Error("POST: expected 'signature' to be a string")
	}
	if postBody["his"] != nil {
		t.Error("POST: expected 'his' to be null/absent")
	}
}

// ---------------------------------------------------------------------------
// parseCustomParams edge cases  (via POST /v1/challenge)
// ---------------------------------------------------------------------------

func TestParseCustomParams_EdgeCases(t *testing.T) {
	router, _ := setupTest(t)

	t.Run("empty param name is ignored", func(t *testing.T) {
		// params.=value should be ignored because paramName == ""
		req := httptest.NewRequest(http.MethodPost, "/v1/challenge?params.=ignored", nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d", w.Code)
		}

		body := parseBody(t, w)
		params := body["parameters"].(map[string]interface{})
		data, _ := params["data"].(map[string]interface{})
		if data != nil {
			if _, exists := data[""]; exists {
				t.Error("empty param name should not appear in data")
			}
		}
	})

	t.Run("non-params query params are ignored", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/challenge?other=value&params.keep=yes", nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d", w.Code)
		}

		body := parseBody(t, w)
		params := body["parameters"].(map[string]interface{})
		data, _ := params["data"].(map[string]interface{})

		if _, exists := data["other"]; exists {
			t.Error("non-params query param should not appear in data")
		}
		if data == nil || data["keep"] != "yes" {
			t.Error("params.keep should appear in data as 'keep'")
		}
	})
}

// ---------------------------------------------------------------------------
// HandleVerify  --  completely invalid JSON body returns 400
// ---------------------------------------------------------------------------

func TestHandleVerify_InvalidJSON(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/verify",
		strings.NewReader("not-json"))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for invalid JSON, got %d", w.Code)
	}

	body := parseBody(t, w)
	if code, _ := body["code"].(string); code != "BAD_REQUEST" {
		t.Errorf("expected code \"BAD_REQUEST\", got %q", code)
	}
}

// ---------------------------------------------------------------------------
// HandleVerifySignature  --  completely invalid JSON body returns 400
// ---------------------------------------------------------------------------

func TestHandleVerifySignature_InvalidJSON(t *testing.T) {
	router, _ := setupTest(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/verify/signature",
		strings.NewReader("{broken json"))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400 for invalid JSON, got %d", w.Code)
	}

	body := parseBody(t, w)
	if code, _ := body["code"].(string); code != "BAD_REQUEST" {
		t.Errorf("expected code \"BAD_REQUEST\", got %q", code)
	}
}

// ---------------------------------------------------------------------------
// NewLimiter  --  requests to unregistered paths bypass the limiter
// ---------------------------------------------------------------------------

func TestNewLimiter_UnregisteredPath(t *testing.T) {
	gin.SetMode(gin.TestMode)

	r := gin.New()
	r.Use(NewLimiter(rate.Limit(1), 1, 1*time.Millisecond, nil))
	r.GET("/registered", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	// Request to a path that has no handler — FullPath() == ""
	// The limiter should skip it entirely.
	req := httptest.NewRequest(http.MethodGet, "/unregistered", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	// Gin returns 404 for unregistered routes; the limiter must not interfere.
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected status 404 for unregistered path, got %d", w.Code)
	}
}
