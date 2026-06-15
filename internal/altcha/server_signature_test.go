package altcha

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// helpers for building test payloads
// ---------------------------------------------------------------------------

// buildValidPayload constructs a ServerSignaturePayload with a correct HMAC
// signature so that verification succeeds.
func buildValidPayload(hmacKey string) (ServerSignaturePayload, error) {
	vd := url.Values{}
	vd.Set("classification", "human")
	vd.Set("ipAddress", "127.0.0.1")
	vd.Set("score", "1.0")
	vd.Set("verified", "true")
	vd.Set("expire", strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10))

	verificationData := vd.Encode()

	// Compute expected signature: HMAC(algorithm, hash(algorithm, vd), key)
	h := sha256.Sum256([]byte(verificationData))
	mac, err := hmacHex(SHA256, h[:], hmacKey)
	if err != nil {
		return ServerSignaturePayload{}, err
	}

	return ServerSignaturePayload{
		Algorithm:        SHA256,
		VerificationData: verificationData,
		Signature:        mac,
		Verified:         true,
	}, nil
}

// ---------------------------------------------------------------------------
// VerifyServerSignature
// ---------------------------------------------------------------------------

func TestVerifyServerSignature_ValidStruct(t *testing.T) {
	hmacKey := "test-hmac-secret"
	payload, err := buildValidPayload(hmacKey)
	if err != nil {
		t.Fatalf("buildValidPayload: %v", err)
	}

	result, err := VerifyServerSignature(payload, hmacKey)
	if err != nil {
		t.Fatalf("VerifyServerSignature returned error: %v", err)
	}
	if !result.Verified {
		t.Errorf("Verified = false, want true (Expired=%v, InvalidSignature=%v, InvalidSolution=%v)",
			result.Expired, result.InvalidSignature, result.InvalidSolution)
	}
	if result.Expired {
		t.Error("Expired = true, want false")
	}
	if result.InvalidSignature {
		t.Error("InvalidSignature = true, want false")
	}
	if result.InvalidSolution {
		t.Error("InvalidSolution = true, want false")
	}
	if result.VerificationData == nil {
		t.Fatal("VerificationData should be populated")
	}
	if result.VerificationData.Classification != "human" {
		t.Errorf("Classification = %q, want %q", result.VerificationData.Classification, "human")
	}
}

func TestVerifyServerSignature_TamperedSignature(t *testing.T) {
	hmacKey := "test-hmac-secret"
	payload, err := buildValidPayload(hmacKey)
	if err != nil {
		t.Fatalf("buildValidPayload: %v", err)
	}

	// Tamper with the signature
	payload.Signature = "deadbeef00000000deadbeef00000000deadbeef00000000deadbeef00000000"

	result, err := VerifyServerSignature(payload, hmacKey)
	if err != nil {
		t.Fatalf("VerifyServerSignature returned error: %v", err)
	}
	if result.Verified {
		t.Error("Verified = true, want false for tampered signature")
	}
	if !result.InvalidSignature {
		t.Error("InvalidSignature = false, want true for tampered signature")
	}
}

func TestVerifyServerSignature_WrongKey(t *testing.T) {
	hmacKey := "test-hmac-secret"
	payload, err := buildValidPayload(hmacKey)
	if err != nil {
		t.Fatalf("buildValidPayload: %v", err)
	}

	// Verify with a different key
	result, err := VerifyServerSignature(payload, "wrong-key")
	if err != nil {
		t.Fatalf("VerifyServerSignature returned error: %v", err)
	}
	if result.Verified {
		t.Error("Verified = true, want false for wrong HMAC key")
	}
	if !result.InvalidSignature {
		t.Error("InvalidSignature = false, want true for wrong HMAC key")
	}
}

func TestVerifyServerSignature_Base64String(t *testing.T) {
	hmacKey := "test-hmac-secret"
	payload, err := buildValidPayload(hmacKey)
	if err != nil {
		t.Fatalf("buildValidPayload: %v", err)
	}

	// Marshal to JSON then base64
	jsonBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	b64 := base64.StdEncoding.EncodeToString(jsonBytes)

	result, err := VerifyServerSignature(b64, hmacKey)
	if err != nil {
		t.Fatalf("VerifyServerSignature returned error: %v", err)
	}
	if !result.Verified {
		t.Errorf("Verified = false, want true for base64 string payload (Expired=%v, InvalidSignature=%v, InvalidSolution=%v)",
			result.Expired, result.InvalidSignature, result.InvalidSolution)
	}
}

func TestVerifyServerSignature_ExpiredPayload(t *testing.T) {
	hmacKey := "test-hmac-secret"

	vd := url.Values{}
	vd.Set("classification", "human")
	vd.Set("verified", "true")
	vd.Set("expire", strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10))

	verificationData := vd.Encode()

	h := sha256.Sum256([]byte(verificationData))
	mac, _ := hmacHex(SHA256, h[:], hmacKey)

	payload := ServerSignaturePayload{
		Algorithm:        SHA256,
		VerificationData: verificationData,
		Signature:        mac,
		Verified:         true,
	}

	result, err := VerifyServerSignature(payload, hmacKey)
	if err != nil {
		t.Fatalf("VerifyServerSignature returned error: %v", err)
	}
	if !result.Expired {
		t.Error("Expired = false, want true for expired payload")
	}
	if result.Verified {
		t.Error("Verified = true, want false for expired payload")
	}
}

func TestVerifyServerSignature_VerifiedFalse(t *testing.T) {
	hmacKey := "test-hmac-secret"

	vd := url.Values{}
	vd.Set("verified", "false")
	vd.Set("expire", strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10))

	verificationData := vd.Encode()
	h := sha256.Sum256([]byte(verificationData))
	mac, _ := hmacHex(SHA256, h[:], hmacKey)

	payload := ServerSignaturePayload{
		Algorithm:        SHA256,
		VerificationData: verificationData,
		Signature:        mac,
		Verified:         false, // payload-level verified is false
	}

	result, err := VerifyServerSignature(payload, hmacKey)
	if err != nil {
		t.Fatalf("VerifyServerSignature returned error: %v", err)
	}
	if result.Verified {
		t.Error("Verified = true, want false when payload.Verified is false")
	}
	if !result.InvalidSolution {
		t.Error("InvalidSolution = false, want true when payload.Verified is false")
	}
}

func TestVerifyServerSignature_InvalidBase64(t *testing.T) {
	_, err := VerifyServerSignature("not-valid-base64!!!", "key")
	if err == nil {
		t.Error("expected error for invalid base64 input")
	}
}

// ---------------------------------------------------------------------------
// ParseVerificationData
// ---------------------------------------------------------------------------

func TestParseVerificationData_AllFields(t *testing.T) {
	v := url.Values{}
	v.Set("classification", "human")
	v.Set("country", "US")
	v.Set("detectedLanguage", "en")
	v.Set("email", "user@example.com")
	v.Set("expire", "1700000000")
	v.Set("fields", "email,name,phone")
	v.Set("fieldsHash", "abc123")
	v.Set("ipAddress", "192.168.1.1")
	v.Set("reasons", "low_risk,known_ip")
	v.Set("score", "0.95")
	v.Set("time", "1699999000")
	v.Set("verified", "true")

	vd := ParseVerificationData(v.Encode())
	if vd == nil {
		t.Fatal("ParseVerificationData returned nil")
	}

	if vd.Classification != "human" {
		t.Errorf("Classification = %q, want %q", vd.Classification, "human")
	}
	if vd.Country != "US" {
		t.Errorf("Country = %q, want %q", vd.Country, "US")
	}
	if vd.DetectedLanguage != "en" {
		t.Errorf("DetectedLanguage = %q, want %q", vd.DetectedLanguage, "en")
	}
	if vd.Email != "user@example.com" {
		t.Errorf("Email = %q, want %q", vd.Email, "user@example.com")
	}
	if vd.Expire != 1700000000 {
		t.Errorf("Expire = %d, want 1700000000", vd.Expire)
	}
	if vd.FieldsHash != "abc123" {
		t.Errorf("FieldsHash = %q, want %q", vd.FieldsHash, "abc123")
	}
	if vd.IpAddress != "192.168.1.1" {
		t.Errorf("IpAddress = %q, want %q", vd.IpAddress, "192.168.1.1")
	}
	if vd.Score != 0.95 {
		t.Errorf("Score = %f, want 0.95", vd.Score)
	}
	if vd.Time != 1699999000 {
		t.Errorf("Time = %d, want 1699999000", vd.Time)
	}
	if !vd.Verified {
		t.Error("Verified = false, want true")
	}

	// Fields (comma-separated)
	if len(vd.Fields) != 3 {
		t.Fatalf("Fields length = %d, want 3", len(vd.Fields))
	}
	expectedFields := []string{"email", "name", "phone"}
	for i, f := range expectedFields {
		if vd.Fields[i] != f {
			t.Errorf("Fields[%d] = %q, want %q", i, vd.Fields[i], f)
		}
	}

	// Reasons (comma-separated)
	if len(vd.Reasons) != 2 {
		t.Fatalf("Reasons length = %d, want 2", len(vd.Reasons))
	}
	expectedReasons := []string{"low_risk", "known_ip"}
	for i, r := range expectedReasons {
		if vd.Reasons[i] != r {
			t.Errorf("Reasons[%d] = %q, want %q", i, vd.Reasons[i], r)
		}
	}
}

func TestParseVerificationData_EmptyString(t *testing.T) {
	vd := ParseVerificationData("")
	if vd == nil {
		t.Fatal("ParseVerificationData returned nil for empty string")
	}
	// All fields should be zero-valued
	if vd.Classification != "" {
		t.Errorf("Classification = %q, want empty", vd.Classification)
	}
	if vd.Verified {
		t.Error("Verified = true, want false for empty data")
	}
	if vd.Score != 0 {
		t.Errorf("Score = %f, want 0", vd.Score)
	}
}

func TestParseVerificationData_VerifiedNotTrue(t *testing.T) {
	vd := ParseVerificationData("verified=false")
	if vd == nil {
		t.Fatal("ParseVerificationData returned nil")
	}
	if vd.Verified {
		t.Error("Verified = true, want false when value is 'false'")
	}
}

func TestParseVerificationData_VerifiedMissing(t *testing.T) {
	vd := ParseVerificationData("classification=bot")
	if vd == nil {
		t.Fatal("ParseVerificationData returned nil")
	}
	if vd.Verified {
		t.Error("Verified = true, want false when verified field is absent")
	}
}

func TestParseVerificationData_ExtraFields(t *testing.T) {
	v := url.Values{}
	v.Set("classification", "human")
	v.Set("customKey1", "customValue1")
	v.Set("customKey2", "customValue2")

	vd := ParseVerificationData(v.Encode())
	if vd == nil {
		t.Fatal("ParseVerificationData returned nil")
	}
	if vd.Extra == nil {
		t.Fatal("Extra should be initialized")
	}
	if vd.Extra["customKey1"] != "customValue1" {
		t.Errorf("Extra[customKey1] = %q, want %q", vd.Extra["customKey1"], "customValue1")
	}
	if vd.Extra["customKey2"] != "customValue2" {
		t.Errorf("Extra[customKey2] = %q, want %q", vd.Extra["customKey2"], "customValue2")
	}
}

func TestParseVerificationData_MalformedInput(t *testing.T) {
	// url.ParseQuery is quite lenient, but truly malformed sequences
	// like a lone % should trigger an error and return nil.
	vd := ParseVerificationData("%ZZinvalid")
	if vd != nil {
		t.Error("expected nil for malformed percent-encoding")
	}
}

// ---------------------------------------------------------------------------
// VerifyFieldsHash
// ---------------------------------------------------------------------------

func TestVerifyFieldsHash_Match(t *testing.T) {
	formData := map[string][]string{
		"email": {"user@example.com"},
		"name":  {"John Doe"},
		"phone": {"+1234567890"},
	}
	fields := []string{"email", "name", "phone"}

	// Compute expected hash: SHA-256 of "user@example.com\nJohn Doe\n+1234567890"
	combined := "user@example.com\nJohn Doe\n+1234567890"
	h := sha256.Sum256([]byte(combined))
	fieldsHash := hex.EncodeToString(h[:])

	match, err := VerifyFieldsHash(formData, fields, fieldsHash, SHA256)
	if err != nil {
		t.Fatalf("VerifyFieldsHash returned error: %v", err)
	}
	if !match {
		t.Error("VerifyFieldsHash = false, want true")
	}
}

func TestVerifyFieldsHash_Mismatch(t *testing.T) {
	formData := map[string][]string{
		"email": {"user@example.com"},
		"name":  {"John Doe"},
		"phone": {"+1234567890"},
	}
	fields := []string{"email", "name", "phone"}

	// Compute hash with a different phone value
	combined := "user@example.com\nJohn Doe\n+9999999999"
	h := sha256.Sum256([]byte(combined))
	fieldsHash := hex.EncodeToString(h[:])

	match, err := VerifyFieldsHash(formData, fields, fieldsHash, SHA256)
	if err != nil {
		t.Fatalf("VerifyFieldsHash returned error: %v", err)
	}
	if match {
		t.Error("VerifyFieldsHash = true, want false when field values differ")
	}
}

func TestVerifyFieldsHash_MissingField(t *testing.T) {
	formData := map[string][]string{
		"email": {"user@example.com"},
		"name":  {"John Doe"},
		// "phone" is missing
	}
	fields := []string{"email", "name", "phone"}

	// Hash where phone is empty string
	combined := "user@example.com\nJohn Doe\n"
	h := sha256.Sum256([]byte(combined))
	fieldsHash := hex.EncodeToString(h[:])

	match, err := VerifyFieldsHash(formData, fields, fieldsHash, SHA256)
	if err != nil {
		t.Fatalf("VerifyFieldsHash returned error: %v", err)
	}
	if !match {
		t.Error("VerifyFieldsHash = false, want true (missing field treated as empty)")
	}
}

func TestVerifyFieldsHash_EmptyFields(t *testing.T) {
	formData := map[string][]string{}
	fields := []string{}

	// Hash of empty string
	h := sha256.Sum256([]byte(""))
	fieldsHash := hex.EncodeToString(h[:])

	match, err := VerifyFieldsHash(formData, fields, fieldsHash, SHA256)
	if err != nil {
		t.Fatalf("VerifyFieldsHash returned error: %v", err)
	}
	if !match {
		t.Error("VerifyFieldsHash = false, want true for empty fields")
	}
}

func TestVerifyFieldsHash_UnsupportedAlgorithm(t *testing.T) {
	formData := map[string][]string{
		"email": {"test@test.com"},
	}
	fields := []string{"email"}

	_, err := VerifyFieldsHash(formData, fields, "abc", Algorithm("MD5"))
	if err == nil {
		t.Error("expected error for unsupported algorithm")
	}
}

func TestVerifyFieldsHash_SHA512(t *testing.T) {
	formData := map[string][]string{
		"email": {"user@example.com"},
	}
	fields := []string{"email"}

	// Use the package's own hashBytes to compute the expected value
	h, err := hashBytes(SHA512, []byte("user@example.com"))
	if err != nil {
		t.Fatalf("hashBytes: %v", err)
	}
	fieldsHash := hex.EncodeToString(h)

	match, err := VerifyFieldsHash(formData, fields, fieldsHash, SHA512)
	if err != nil {
		t.Fatalf("VerifyFieldsHash returned error: %v", err)
	}
	if !match {
		t.Error("VerifyFieldsHash = false, want true for SHA-512")
	}
}

func TestVerifyFieldsHash_SingleField(t *testing.T) {
	formData := map[string][]string{
		"email": {"test@example.com"},
	}
	fields := []string{"email"}

	h := sha256.Sum256([]byte("test@example.com"))
	fieldsHash := hex.EncodeToString(h[:])

	match, err := VerifyFieldsHash(formData, fields, fieldsHash, SHA256)
	if err != nil {
		t.Fatalf("VerifyFieldsHash returned error: %v", err)
	}
	if !match {
		t.Error("VerifyFieldsHash = false, want true for single field")
	}
}

func TestVerifyFieldsHash_ChangedFieldValue(t *testing.T) {
	formData := map[string][]string{
		"email": {"original@example.com"},
		"name":  {"Alice"},
	}
	fields := []string{"email", "name"}

	// Compute hash with different email
	h := sha256.Sum256([]byte("changed@example.com\nAlice"))
	fieldsHash := hex.EncodeToString(h[:])

	match, err := VerifyFieldsHash(formData, fields, fieldsHash, SHA256)
	if err != nil {
		t.Fatalf("VerifyFieldsHash returned error: %v", err)
	}
	if match {
		t.Error("VerifyFieldsHash = true, want false when a field value changed")
	}
}

// ---------------------------------------------------------------------------
// parsePayload (internal)
// ---------------------------------------------------------------------------

func TestParsePayload_Struct(t *testing.T) {
	input := ServerSignaturePayload{
		Algorithm:        SHA256,
		VerificationData: "verified=true",
		Signature:        "abc123",
		Verified:         true,
	}
	p, err := parsePayload(input)
	if err != nil {
		t.Fatalf("parsePayload returned error: %v", err)
	}
	if p.Algorithm != SHA256 {
		t.Errorf("Algorithm = %q, want %q", p.Algorithm, SHA256)
	}
	if p.Signature != "abc123" {
		t.Errorf("Signature = %q, want %q", p.Signature, "abc123")
	}
}

func TestParsePayload_Base64String(t *testing.T) {
	original := ServerSignaturePayload{
		Algorithm:        SHA256,
		VerificationData: "verified=true&score=1",
		Signature:        "sig123",
		Verified:         true,
	}
	jsonBytes, _ := json.Marshal(original)
	b64 := base64.StdEncoding.EncodeToString(jsonBytes)

	p, err := parsePayload(b64)
	if err != nil {
		t.Fatalf("parsePayload returned error: %v", err)
	}
	if p.Algorithm != SHA256 {
		t.Errorf("Algorithm = %q, want %q", p.Algorithm, SHA256)
	}
	if p.VerificationData != "verified=true&score=1" {
		t.Errorf("VerificationData = %q, want %q", p.VerificationData, "verified=true&score=1")
	}
	if p.Signature != "sig123" {
		t.Errorf("Signature = %q, want %q", p.Signature, "sig123")
	}
	if !p.Verified {
		t.Error("Verified = false, want true")
	}
}

func TestParsePayload_InvalidBase64(t *testing.T) {
	_, err := parsePayload("!!!not-valid-base64")
	if err == nil {
		t.Error("expected error for invalid base64 string")
	}
}

func TestParsePayload_InvalidJSON(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("not json"))
	_, err := parsePayload(b64)
	if err == nil {
		t.Error("expected error for invalid JSON in base64 string")
	}
}
