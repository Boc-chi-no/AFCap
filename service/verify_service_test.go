package service

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"afcap/internal/altcha"
	"afcap/model"
	"afcap/setting"
	"afcap/store"
)

// ---------------------------------------------------------------------------
// Verify — full roundtrip
// ---------------------------------------------------------------------------

func TestVerify_FullRoundtrip(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)

	hmacSecret := setting.Cfg.Altcha.HMACSecret
	hmacKeySecret := setting.Cfg.Altcha.HMACKeySecret
	algorithm := setting.Cfg.Altcha.Algorithm
	cost := setting.Cfg.Altcha.Cost
	keyLength := setting.Cfg.Altcha.KeyLength
	expiresIn := setting.Cfg.Altcha.ExpiresIn

	counter := 0
	challengeID := "full-roundtrip-id"
	expiresAt := time.Now().Add(time.Duration(expiresIn) * time.Second)
	deriveKey := getDeriveKeyFunc(algorithm)

	// 1. Create challenge (counter=0 so the solver finds it on the first try).
	challenge, err := altcha.CreateChallenge(altcha.CreateChallengeOptions{
		Algorithm:              algorithm,
		Cost:                   cost,
		KeyLength:              keyLength,
		Counter:                &counter,
		DeriveKey:              deriveKey,
		HMACSignatureSecret:    hmacSecret,
		HMACKeySignatureSecret: hmacKeySecret,
		ExpiresAt:              &expiresAt,
		Data:                   map[string]interface{}{challengeIDDataKey: challengeID},
	})
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	// 2. Solve the challenge.
	solution, err := altcha.SolveChallenge(altcha.SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    deriveKey,
	})
	if err != nil {
		t.Fatalf("SolveChallenge: %v", err)
	}
	if solution == nil {
		t.Fatal("SolveChallenge returned nil solution")
	}
	if err := ps.SaveChallengeState(challengeID, store.ChallengeState{}, time.Duration(expiresIn)*time.Second); err != nil {
		t.Fatalf("SaveChallengeState: %v", err)
	}

	// 3. Build the payload (base64-encoded JSON).
	payload := altcha.Payload{
		Challenge: challenge,
		Solution:  *solution,
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal payload: %v", err)
	}
	payloadB64 := base64.StdEncoding.EncodeToString(payloadJSON)

	// 4. Build VerifyRequest and call Verify.
	req := model.VerifyRequest{
		Payload: json.RawMessage(fmt.Sprintf("%q", payloadB64)),
	}
	resp, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if !resp.Verified {
		t.Errorf("Expected verified=true, got false. Reason: %s", resp.Reason)
	}
	if resp.Payload == "" {
		t.Error("Response payload should not be empty on success")
	}
	if resp.Signature == "" {
		t.Error("Response signature should not be empty on success")
	}
	if resp.VerificationData == "" {
		t.Error("VerificationData should not be empty on success")
	}
	if resp.ID != challengeID {
		t.Errorf("response ID = %q, want challenge ID %q", resp.ID, challengeID)
	}
	if !strings.Contains(resp.VerificationData, "challengeId="+challengeID) {
		t.Errorf("VerificationData does not contain challengeId=%q: %s", challengeID, resp.VerificationData)
	}
}

// ---------------------------------------------------------------------------
// Verify — failure cases
// ---------------------------------------------------------------------------

func TestVerify_EmptyPayload(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)

	req := model.VerifyRequest{
		Payload: json.RawMessage(`""`),
	}
	resp, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if resp.Verified {
		t.Error("Expected verified=false for empty payload")
	}
}

func TestVerify_InvalidPayload(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)

	// Not valid JSON at all.
	req := model.VerifyRequest{
		Payload: json.RawMessage(`"not-valid-base64!!!"`),
	}
	resp, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if resp.Verified {
		t.Error("Expected verified=false for invalid payload")
	}
}

// ---------------------------------------------------------------------------
// VerifySignature
// ---------------------------------------------------------------------------

func TestVerifySignature_Valid(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)
	hmacSecret := setting.Cfg.Altcha.HMACSecret

	// Build a valid server signature payload.
	expireAt := time.Now().Add(90 * time.Second).Unix()
	vd := fmt.Sprintf(
		"verified=true&expire=%d&challengeId=challenge-test&ipAddress=127.0.0.1&origin=test&score=0&penalty=0&classification=GOOD",
		expireAt,
	)
	sig := computeServerSignature(vd, hmacSecret)

	serverPayload := altcha.ServerSignaturePayload{
		Algorithm:        altcha.SHA256,
		VerificationData: vd,
		Signature:        sig,
		Verified:         true,
	}
	spJSON, _ := json.Marshal(serverPayload)
	spB64 := base64.StdEncoding.EncodeToString(spJSON)

	rawPayload := json.RawMessage(fmt.Sprintf("%q", spB64))
	resp, err := vs.VerifySignature(rawPayload)
	if err != nil {
		t.Fatalf("VerifySignature returned error: %v", err)
	}
	if !resp.Verified {
		t.Errorf("Expected verified=true, got false. Reason: %s", resp.Reason)
	}
	if resp.VerificationData == nil || resp.VerificationData.Extra["challengeId"] != "challenge-test" {
		t.Fatalf("expected extra.challengeId, got %#v", resp.VerificationData)
	}
}

func TestVerifySignature_Duplicate(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)
	hmacSecret := setting.Cfg.Altcha.HMACSecret

	expireAt := time.Now().Add(90 * time.Second).Unix()
	vd := fmt.Sprintf(
		"verified=true&expire=%d&ipAddress=10.0.0.1&origin=test&score=0&penalty=0&classification=GOOD",
		expireAt,
	)
	sig := computeServerSignature(vd, hmacSecret)

	serverPayload := altcha.ServerSignaturePayload{
		Algorithm:        altcha.SHA256,
		VerificationData: vd,
		Signature:        sig,
		Verified:         true,
	}
	spJSON, _ := json.Marshal(serverPayload)
	spB64 := base64.StdEncoding.EncodeToString(spJSON)
	rawPayload := json.RawMessage(fmt.Sprintf("%q", spB64))

	// First call: should succeed.
	resp1, err := vs.VerifySignature(rawPayload)
	if err != nil {
		t.Fatalf("First VerifySignature returned error: %v", err)
	}
	if !resp1.Verified {
		t.Fatalf("First call: expected verified=true, got false. Reason: %s", resp1.Reason)
	}

	// Second call with identical raw payload: should be rejected as duplicate.
	resp2, err := vs.VerifySignature(rawPayload)
	if err != nil {
		t.Fatalf("Second VerifySignature returned error: %v", err)
	}
	if resp2.Verified {
		t.Error("Second call: expected verified=false for duplicate payload")
	}
	if resp2.Reason != "PAYLOAD_ALREADY_USED" {
		t.Errorf("Second call: Reason = %q, want PAYLOAD_ALREADY_USED", resp2.Reason)
	}
}

func TestVerifySignature_ReplayStoreErrorFailsClosed(t *testing.T) {
	bs, err := store.NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("NewBadgerStore: %v", err)
	}
	ps := store.NewPayloadStore(bs)
	vs := NewVerifyService(ps)

	expireAt := time.Now().Add(90 * time.Second).Unix()
	vd := fmt.Sprintf("verified=true&expire=%d&ipAddress=127.0.0.1&origin=test&score=0&penalty=0&classification=GOOD", expireAt)
	serverPayload := altcha.ServerSignaturePayload{
		Algorithm:        altcha.SHA256,
		VerificationData: vd,
		Signature:        computeServerSignature(vd, setting.Cfg.Altcha.HMACSecret),
		Verified:         true,
	}
	encoded, err := json.Marshal(serverPayload)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if err := bs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	resp, err := vs.VerifySignature(json.RawMessage(encoded))
	if err == nil {
		t.Fatal("expected replay store error")
	}
	if resp.Verified {
		t.Fatal("storage failure must not return verified=true")
	}
}

// ---------------------------------------------------------------------------
// computeServerSignature (unexported)
// ---------------------------------------------------------------------------

func TestComputeServerSignature_Deterministic(t *testing.T) {
	vd := "verified=true&expire=9999999999&ipAddress=127.0.0.1"
	secret := "test-hmac-secret"

	sig1 := computeServerSignature(vd, secret)
	sig2 := computeServerSignature(vd, secret)

	if sig1 != sig2 {
		t.Errorf("computeServerSignature not deterministic: %q != %q", sig1, sig2)
	}
	if sig1 == "" {
		t.Error("Signature should not be empty")
	}

	// Verify the signature manually: HMAC-SHA256(SHA256(vd), secret).
	h := sha256.Sum256([]byte(vd))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(h[:])
	expected := hex.EncodeToString(mac.Sum(nil))

	if sig1 != expected {
		t.Errorf("Signature = %q, expected %q", sig1, expected)
	}
}

func TestComputeServerSignature_DifferentInputs(t *testing.T) {
	secret := "test-hmac-secret"

	sig1 := computeServerSignature("data-a", secret)
	sig2 := computeServerSignature("data-b", secret)

	if sig1 == sig2 {
		t.Error("Different inputs should produce different signatures")
	}
}

// ---------------------------------------------------------------------------
// parsePayload (unexported)
// ---------------------------------------------------------------------------

func TestParsePayload_Base64(t *testing.T) {
	inner := altcha.Payload{
		Challenge: altcha.Challenge{
			Parameters: altcha.ChallengeParameters{
				Algorithm: "PBKDF2/SHA-256",
				Salt:      "abc123",
			},
		},
		Solution: altcha.Solution{
			Counter:    42,
			DerivedKey: "deadbeef",
		},
	}
	innerJSON, _ := json.Marshal(inner)
	b64 := base64.StdEncoding.EncodeToString(innerJSON)

	raw := json.RawMessage(fmt.Sprintf("%q", b64))
	p, err := parsePayload(raw)
	if err != nil {
		t.Fatalf("parsePayload base64: %v", err)
	}
	if p.Challenge.Parameters.Algorithm != "PBKDF2/SHA-256" {
		t.Errorf("Algorithm = %q, want PBKDF2/SHA-256", p.Challenge.Parameters.Algorithm)
	}
	if p.Solution.Counter != 42 {
		t.Errorf("Counter = %d, want 42", p.Solution.Counter)
	}
	if p.Solution.DerivedKey != "deadbeef" {
		t.Errorf("DerivedKey = %q, want deadbeef", p.Solution.DerivedKey)
	}
}

func TestParsePayload_JSONObject(t *testing.T) {
	payload := altcha.Payload{
		Challenge: altcha.Challenge{
			Parameters: altcha.ChallengeParameters{
				Algorithm: "SHA-256",
				Salt:      "saltvalue",
			},
		},
		Solution: altcha.Solution{
			Counter:    7,
			DerivedKey: "cafe",
		},
	}
	raw, _ := json.Marshal(payload)

	p, err := parsePayload(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("parsePayload JSON object: %v", err)
	}
	if p.Challenge.Parameters.Algorithm != "SHA-256" {
		t.Errorf("Algorithm = %q, want SHA-256", p.Challenge.Parameters.Algorithm)
	}
	if p.Solution.Counter != 7 {
		t.Errorf("Counter = %d, want 7", p.Solution.Counter)
	}
}

func TestParsePayload_Invalid(t *testing.T) {
	cases := []struct {
		name string
		raw  json.RawMessage
	}{
		{"plain string", json.RawMessage(`"hello"`)},
		{"invalid json", json.RawMessage(`{invalid json`)},
		{"number", json.RawMessage(`12345`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parsePayload(tc.raw)
			if err == nil {
				t.Error("Expected error for invalid payload, got nil")
			}
		})
	}
}

// ---------------------------------------------------------------------------
// failResponse (unexported)
// ---------------------------------------------------------------------------

func TestFailResponse(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)

	resp := vs.failResponse("TEST_CODE", "test error message")

	if resp.Verified {
		t.Error("failResponse: Verified should be false")
	}
	if resp.Reason != "test error message" {
		t.Errorf("failResponse: Reason = %q, want %q", resp.Reason, "test error message")
	}
	if resp.Algorithm != "SHA-256" {
		t.Errorf("failResponse: Algorithm = %q, want SHA-256", resp.Algorithm)
	}
	if resp.ID == "" {
		t.Error("failResponse: ID should not be empty (should be a UUID)")
	}
	if resp.Payload != "" {
		t.Error("failResponse: Payload should be empty")
	}
	if resp.Signature != "" {
		t.Error("failResponse: Signature should be empty")
	}
	if resp.VerificationData != "" {
		t.Error("failResponse: VerificationData should be empty")
	}
	if resp.Score != 0 {
		t.Errorf("failResponse: Score = %f, want 0", resp.Score)
	}

	// Suppress unused import warning.
}

// ---------------------------------------------------------------------------
// Verify — captcha code validation tests (T3)
// ---------------------------------------------------------------------------

// buildVerifiedPayload is a helper that creates a challenge, solves it, and
// returns the VerifyRequest payload ready for submission.
func buildVerifiedPayload(t *testing.T, ps *store.PayloadStore, state *store.ChallengeState) (model.VerifyRequest, *altcha.Challenge, string) {
	t.Helper()
	hmacSecret := setting.Cfg.Altcha.HMACSecret
	hmacKeySecret := setting.Cfg.Altcha.HMACKeySecret
	algorithm := setting.Cfg.Altcha.Algorithm
	cost := setting.Cfg.Altcha.Cost
	keyLength := setting.Cfg.Altcha.KeyLength
	expiresIn := setting.Cfg.Altcha.ExpiresIn

	counter := 0
	challengeID := "verified-payload-id"
	expiresAt := time.Now().Add(time.Duration(expiresIn) * time.Second)
	deriveKey := getDeriveKeyFunc(algorithm)

	challenge, err := altcha.CreateChallenge(altcha.CreateChallengeOptions{
		Algorithm:              algorithm,
		Cost:                   cost,
		KeyLength:              keyLength,
		Counter:                &counter,
		DeriveKey:              deriveKey,
		HMACSignatureSecret:    hmacSecret,
		HMACKeySignatureSecret: hmacKeySecret,
		ExpiresAt:              &expiresAt,
		Data:                   map[string]interface{}{challengeIDDataKey: challengeID},
	})
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	solution, err := altcha.SolveChallenge(altcha.SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    deriveKey,
	})
	if err != nil {
		t.Fatalf("SolveChallenge: %v", err)
	}

	payload := altcha.Payload{
		Challenge: challenge,
		Solution:  *solution,
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal payload: %v", err)
	}
	payloadB64 := base64.StdEncoding.EncodeToString(payloadJSON)
	if state != nil {
		if err := ps.SaveChallengeState(challengeID, *state, time.Duration(expiresIn)*time.Second); err != nil {
			t.Fatalf("SaveChallengeState: %v", err)
		}
	}

	return model.VerifyRequest{
		Payload: json.RawMessage(fmt.Sprintf("%q", payloadB64)),
	}, &challenge, challengeID
}

func TestVerify_CorrectCaptchaCode(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)

	expectedAnswer := "Ab3x"
	req, _, _ := buildVerifiedPayload(t, ps, &store.ChallengeState{CaptchaRequired: true, CaptchaAnswer: expectedAnswer})

	// Submit with the correct code.
	req.Code = expectedAnswer
	resp, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if !resp.Verified {
		t.Errorf("Expected verified=true with correct captcha code, got false. Reason: %s", resp.Reason)
	}
}

func TestVerify_IncorrectCaptchaCode(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)

	req, _, _ := buildVerifiedPayload(t, ps, &store.ChallengeState{CaptchaRequired: true, CaptchaAnswer: "Ab3x"})

	// Submit with the wrong code.
	req.Code = "WRONG"
	resp, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if resp.Verified {
		t.Error("Expected verified=false for incorrect captcha code")
	}
	if resp.Reason != "Incorrect captcha answer" {
		t.Errorf("Reason = %q, want %q", resp.Reason, "Incorrect captcha answer")
	}
}

func TestVerify_ExpiredCaptchaAnswer(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)

	req, _, _ := buildVerifiedPayload(t, ps, nil)

	// Do NOT store any captcha answer — simulate expired/missing.
	req.Code = "anything"
	resp, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if resp.Verified {
		t.Error("Expected verified=false for missing captcha answer")
	}
	if resp.Reason != "Challenge state expired or not found" {
		t.Errorf("Reason = %q, want %q", resp.Reason, "Challenge state expired or not found")
	}
}

func TestVerify_MissingRequiredCaptchaCode(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)
	req, _, _ := buildVerifiedPayload(t, ps, &store.ChallengeState{CaptchaRequired: true, CaptchaAnswer: "Ab3x"})

	resp, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	if resp.Verified || resp.Reason != "Captcha answer is required" {
		t.Fatalf("expected required captcha rejection, got verified=%v reason=%q", resp.Verified, resp.Reason)
	}
}

// ---------------------------------------------------------------------------
// Verify — replay protection test (T4)
// ---------------------------------------------------------------------------

func TestVerify_ReplayProtection(t *testing.T) {
	ps := newTestPayloadStore(t)
	vs := NewVerifyService(ps)

	req, _, _ := buildVerifiedPayload(t, ps, &store.ChallengeState{})

	// First call: should succeed.
	resp1, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("First Verify returned error: %v", err)
	}
	if !resp1.Verified {
		t.Fatalf("First call: expected verified=true, got false. Reason: %s", resp1.Reason)
	}

	// Second call with the same payload: should be rejected as replay.
	resp2, err := vs.Verify(req, "127.0.0.1", "http://localhost")
	if err != nil {
		t.Fatalf("Second Verify returned error: %v", err)
	}
	if resp2.Verified {
		t.Error("Second call: expected verified=false for replayed payload")
	}
	if resp2.Reason != "This payload has already been verified" {
		t.Errorf("Second call: Reason = %q, want %q", resp2.Reason, "This payload has already been verified")
	}
}

func TestVerify_ReplayKeyDoesNotDependOnCounter(t *testing.T) {
	ps := newTestPayloadStore(t)
	if err := ps.MarkPayloadUsed("signed-id", time.Minute); err != nil {
		t.Fatalf("first MarkPayloadUsed: %v", err)
	}
	if err := ps.MarkPayloadUsed("signed-id", time.Minute); !errors.Is(err, store.ErrAlreadyUsed) {
		t.Fatalf("replay with the same signed id = %v, want ErrAlreadyUsed", err)
	}
}
