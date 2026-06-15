package altcha

import (
	"encoding/hex"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// CreateChallenge
// ---------------------------------------------------------------------------

func TestCreateChallenge_PBKDF2_SHA256_FieldsPopulated(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		Cost:                100,
		DeriveKey:           DeriveKeyPBKDF2(),
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}

	p := challenge.Parameters
	if p.Algorithm != "PBKDF2/SHA-256" {
		t.Errorf("Algorithm = %q, want %q", p.Algorithm, "PBKDF2/SHA-256")
	}
	if p.Nonce == "" {
		t.Error("Nonce should be populated")
	}
	if p.Salt == "" {
		t.Error("Salt should be populated")
	}
	if p.Cost != 100 {
		t.Errorf("Cost = %d, want 100", p.Cost)
	}
	if p.KeyLength == 0 {
		t.Error("KeyLength should be populated with default")
	}
	if p.KeyPrefix == "" {
		t.Error("KeyPrefix should be populated")
	}
	if challenge.Signature == "" {
		t.Error("Signature should be populated when HMACSignatureSecret is set")
	}
}

func TestCreateChallenge_WithData(t *testing.T) {
	data := map[string]interface{}{
		"userId":  "user-123",
		"purpose": "login",
	}
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		Cost:                100,
		DeriveKey:           DeriveKeyPBKDF2(),
		Data:                data,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}
	if challenge.Parameters.Data == nil {
		t.Fatal("Data should not be nil")
	}
	if challenge.Parameters.Data["userId"] != "user-123" {
		t.Errorf("Data[userId] = %v, want %q", challenge.Parameters.Data["userId"], "user-123")
	}
	if challenge.Parameters.Data["purpose"] != "login" {
		t.Errorf("Data[purpose] = %v, want %q", challenge.Parameters.Data["purpose"], "login")
	}
}

func TestCreateChallenge_WithExpiresAt(t *testing.T) {
	future := time.Now().Add(10 * time.Minute)
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		Cost:                100,
		DeriveKey:           DeriveKeyPBKDF2(),
		ExpiresAt:           &future,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}
	if challenge.Parameters.ExpiresAt == 0 {
		t.Error("ExpiresAt should be populated")
	}
	if challenge.Parameters.ExpiresAt != future.Unix() {
		t.Errorf("ExpiresAt = %d, want %d", challenge.Parameters.ExpiresAt, future.Unix())
	}
}

func TestCreateChallenge_DefaultKeyLengthAndPrefix(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm: "SHA-256",
		Cost:      100,
		DeriveKey: DeriveKeySHA(),
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}
	p := challenge.Parameters
	if p.KeyLength != 32 {
		t.Errorf("default KeyLength = %d, want 32", p.KeyLength)
	}
	if p.KeyPrefix != "00" {
		t.Errorf("default KeyPrefix = %q, want %q", p.KeyPrefix, "00")
	}
}

func TestCreateChallenge_MissingAlgorithm(t *testing.T) {
	_, err := CreateChallenge(CreateChallengeOptions{
		Cost:      100,
		DeriveKey: DeriveKeySHA(),
	})
	if err == nil {
		t.Fatal("expected error when Algorithm is empty")
	}
}

func TestCreateChallenge_InvalidCost(t *testing.T) {
	_, err := CreateChallenge(CreateChallengeOptions{
		Algorithm: "SHA-256",
		Cost:      0,
		DeriveKey: DeriveKeySHA(),
	})
	if err == nil {
		t.Fatal("expected error when Cost is zero")
	}
}

func TestCreateChallenge_WithDeterministicCounter(t *testing.T) {
	counter := 5
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:              "PBKDF2/SHA-256",
		Cost:                   100,
		Counter:                &counter,
		DeriveKey:              DeriveKeyPBKDF2(),
		HMACAlgorithm:          SHA256,
		HMACSignatureSecret:    "test-hmac-secret",
		HMACKeySignatureSecret: "test-key-sig-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}
	// When Counter is provided, KeyPrefix is derived from the key itself
	if challenge.Parameters.KeyPrefix == "" {
		t.Error("KeyPrefix should be derived from deterministic counter")
	}
	if challenge.Parameters.KeySignature == "" {
		t.Error("KeySignature should be set when HMACKeySignatureSecret is provided")
	}
}

// ---------------------------------------------------------------------------
// SolveChallenge
// ---------------------------------------------------------------------------

func TestSolveChallenge(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm: "PBKDF2/SHA-256",
		Cost:      100,
		DeriveKey: DeriveKeyPBKDF2(),
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    DeriveKeyPBKDF2(),
	})
	if err != nil {
		t.Fatalf("SolveChallenge returned error: %v", err)
	}
	if solution == nil {
		t.Fatal("SolveChallenge returned nil solution")
	}
	if solution.Counter < 0 {
		t.Errorf("Counter = %d, want >= 0", solution.Counter)
	}
	if solution.DerivedKey == "" {
		t.Error("DerivedKey should not be empty")
	}
	// Verify the derived key has the expected hex length (KeyLength bytes * 2)
	expectedHexLen := challenge.Parameters.KeyLength * 2
	if len(solution.DerivedKey) != expectedHexLen {
		t.Errorf("DerivedKey hex length = %d, want %d", len(solution.DerivedKey), expectedHexLen)
	}
}

func TestSolveChallenge_NilDeriveKey(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm: "SHA-256",
		Cost:      100,
		DeriveKey: DeriveKeySHA(),
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}
	_, err = SolveChallenge(SolveChallengeOptions{
		Challenge: challenge,
		DeriveKey: nil,
	})
	if err == nil {
		t.Fatal("expected error when DeriveKey is nil")
	}
}

func TestSolveChallenge_WithStopChan(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm: "SHA-256",
		Cost:      100,
		DeriveKey: DeriveKeySHA(),
		// Use a key prefix that is very unlikely to be found quickly
		KeyPrefix:       "ff",
		KeyPrefixLength: 1,
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}

	stop := make(chan struct{})
	close(stop) // immediately cancel

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    DeriveKeySHA(),
		StopChan:     stop,
	})
	if err != nil {
		t.Fatalf("SolveChallenge returned error: %v", err)
	}
	if solution != nil {
		t.Error("expected nil solution when stop channel is closed")
	}
}

// ---------------------------------------------------------------------------
// VerifySolution
// ---------------------------------------------------------------------------

func TestVerifySolution_FullRoundtrip(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		Cost:                100,
		DeriveKey:           DeriveKeyPBKDF2(),
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    DeriveKeyPBKDF2(),
	})
	if err != nil {
		t.Fatalf("SolveChallenge returned error: %v", err)
	}

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:           challenge,
		Solution:            *solution,
		DeriveKey:           DeriveKeyPBKDF2(),
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution returned error: %v", err)
	}
	if !result.Verified {
		t.Errorf("Verified = false, want true (InvalidSignature=%v, InvalidSolution=%v, Expired=%v)",
			result.InvalidSignature, result.InvalidSolution, result.Expired)
	}
	if result.Expired {
		t.Error("Expired = true, want false")
	}
}

func TestVerifySolution_TamperedCounter(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		Cost:                100,
		DeriveKey:           DeriveKeyPBKDF2(),
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    DeriveKeyPBKDF2(),
	})
	if err != nil {
		t.Fatalf("SolveChallenge returned error: %v", err)
	}

	// Tamper: change the counter to a wrong value
	tamperedSolution := *solution
	tamperedSolution.Counter = solution.Counter + 9999

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:           challenge,
		Solution:            tamperedSolution,
		DeriveKey:           DeriveKeyPBKDF2(),
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution returned error: %v", err)
	}
	if result.Verified {
		t.Error("Verified = true, want false for tampered counter")
	}
}

func TestVerifySolution_ExpiredChallenge(t *testing.T) {
	past := time.Now().Add(-10 * time.Minute)
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		Cost:                100,
		DeriveKey:           DeriveKeyPBKDF2(),
		ExpiresAt:           &past,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}

	// Even with a valid solution, verification should fail due to expiration
	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    DeriveKeyPBKDF2(),
	})
	if err != nil {
		t.Fatalf("SolveChallenge returned error: %v", err)
	}

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:           challenge,
		Solution:            *solution,
		DeriveKey:           DeriveKeyPBKDF2(),
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution returned error: %v", err)
	}
	if !result.Expired {
		t.Error("Expired = false, want true for expired challenge")
	}
	if result.Verified {
		t.Error("Verified = true, want false for expired challenge")
	}
}

func TestVerifySolution_InvalidSignature(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		Cost:                100,
		DeriveKey:           DeriveKeyPBKDF2(),
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    DeriveKeyPBKDF2(),
	})
	if err != nil {
		t.Fatalf("SolveChallenge returned error: %v", err)
	}

	// Tamper with the signature
	challenge.Signature = "deadbeefdeadbeef"

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:           challenge,
		Solution:            *solution,
		DeriveKey:           DeriveKeyPBKDF2(),
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution returned error: %v", err)
	}
	if result.Verified {
		t.Error("Verified = true, want false for invalid signature")
	}
	if result.InvalidSignature == nil || !*result.InvalidSignature {
		t.Error("InvalidSignature should be true for tampered signature")
	}
}

func TestVerifySolution_WithKeySignature(t *testing.T) {
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:              "PBKDF2/SHA-256",
		Cost:                   100,
		DeriveKey:              DeriveKeyPBKDF2(),
		HMACAlgorithm:          SHA256,
		HMACSignatureSecret:    "test-hmac-secret",
		HMACKeySignatureSecret: "test-key-sig-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge returned error: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    DeriveKeyPBKDF2(),
	})
	if err != nil {
		t.Fatalf("SolveChallenge returned error: %v", err)
	}

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:              challenge,
		Solution:               *solution,
		DeriveKey:              DeriveKeyPBKDF2(),
		HMACAlgorithm:          SHA256,
		HMACSignatureSecret:    "test-hmac-secret",
		HMACKeySignatureSecret: "test-key-sig-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution returned error: %v", err)
	}
	if !result.Verified {
		t.Errorf("Verified = false, want true with key signature path (InvalidSignature=%v, InvalidSolution=%v)",
			result.InvalidSignature, result.InvalidSolution)
	}
}

// ---------------------------------------------------------------------------
// Full integration: each DeriveKeyFunc end-to-end
// ---------------------------------------------------------------------------

func TestIntegration_SHA_FullCycle(t *testing.T) {
	deriveKey := DeriveKeySHA()
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "SHA-256",
		Cost:                100,
		DeriveKey:           deriveKey,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    deriveKey,
	})
	if err != nil {
		t.Fatalf("SolveChallenge: %v", err)
	}
	if solution == nil {
		t.Fatal("solution is nil")
	}

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:           challenge,
		Solution:            *solution,
		DeriveKey:           deriveKey,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution: %v", err)
	}
	if !result.Verified {
		t.Errorf("SHA full cycle: Verified = false")
	}
}

func TestIntegration_PBKDF2_FullCycle(t *testing.T) {
	deriveKey := DeriveKeyPBKDF2()
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "PBKDF2/SHA-256",
		Cost:                100,
		DeriveKey:           deriveKey,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    deriveKey,
	})
	if err != nil {
		t.Fatalf("SolveChallenge: %v", err)
	}
	if solution == nil {
		t.Fatal("solution is nil")
	}

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:           challenge,
		Solution:            *solution,
		DeriveKey:           deriveKey,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution: %v", err)
	}
	if !result.Verified {
		t.Errorf("PBKDF2 full cycle: Verified = false")
	}
}

func TestIntegration_Scrypt_FullCycle(t *testing.T) {
	deriveKey := DeriveKeyScrypt()
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "SHA-256",
		Cost:                2, // scrypt N=2 for speed
		DeriveKey:           deriveKey,
		KeyLength:           32,
		MemoryCost:          1, // r=1
		Parallelism:         1, // p=1
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    deriveKey,
	})
	if err != nil {
		t.Fatalf("SolveChallenge: %v", err)
	}
	if solution == nil {
		t.Fatal("solution is nil")
	}

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:           challenge,
		Solution:            *solution,
		DeriveKey:           deriveKey,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution: %v", err)
	}
	if !result.Verified {
		t.Errorf("Scrypt full cycle: Verified = false")
	}
}

func TestIntegration_Argon2id_FullCycle(t *testing.T) {
	deriveKey := DeriveKeyArgon2id()
	challenge, err := CreateChallenge(CreateChallengeOptions{
		Algorithm:           "SHA-256",
		Cost:                1, // iterations
		DeriveKey:           deriveKey,
		KeyLength:           32,
		MemoryCost:          1024, // 1 MiB
		Parallelism:         1,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("CreateChallenge: %v", err)
	}

	solution, err := SolveChallenge(SolveChallengeOptions{
		Challenge:    challenge,
		CounterStart: 0,
		CounterStep:  1,
		DeriveKey:    deriveKey,
	})
	if err != nil {
		t.Fatalf("SolveChallenge: %v", err)
	}
	if solution == nil {
		t.Fatal("solution is nil")
	}

	result, err := VerifySolution(VerifySolutionOptions{
		Challenge:           challenge,
		Solution:            *solution,
		DeriveKey:           deriveKey,
		HMACAlgorithm:       SHA256,
		HMACSignatureSecret: "test-hmac-secret",
	})
	if err != nil {
		t.Fatalf("VerifySolution: %v", err)
	}
	if !result.Verified {
		t.Errorf("Argon2id full cycle: Verified = false")
	}
}

// ---------------------------------------------------------------------------
// Internal helper tests
// ---------------------------------------------------------------------------

func TestPasswordWithCounter(t *testing.T) {
	nonce := []byte{0x01, 0x02, 0x03, 0x04}
	result := passwordWithCounter(nonce, 256)
	if len(result) != len(nonce)+4 {
		t.Fatalf("length = %d, want %d", len(result), len(nonce)+4)
	}
	// First bytes should be the nonce
	for i, b := range nonce {
		if result[i] != b {
			t.Errorf("result[%d] = %x, want %x", i, result[i], b)
		}
	}
	// Last 4 bytes should be counter 256 = 0x00000100 in big-endian
	if result[4] != 0x00 || result[5] != 0x00 || result[6] != 0x01 || result[7] != 0x00 {
		t.Errorf("counter bytes = %x, want 00000100", result[4:])
	}
}

func TestHashBytes(t *testing.T) {
	data := []byte("hello world")

	for _, alg := range []Algorithm{SHA1, SHA256, SHA512} {
		h, err := hashBytes(alg, data)
		if err != nil {
			t.Errorf("hashBytes(%s) returned error: %v", alg, err)
		}
		if len(h) == 0 {
			t.Errorf("hashBytes(%s) returned empty slice", alg)
		}
	}

	// Unsupported algorithm
	_, err := hashBytes(Algorithm("MD5"), data)
	if err == nil {
		t.Error("expected error for unsupported algorithm")
	}
}

func TestHmacHex(t *testing.T) {
	data := []byte("test data")
	key := "test-hmac-secret"

	for _, alg := range []Algorithm{SHA1, SHA256, SHA512} {
		result, err := hmacHex(alg, data, key)
		if err != nil {
			t.Errorf("hmacHex(%s) returned error: %v", alg, err)
		}
		if result == "" {
			t.Errorf("hmacHex(%s) returned empty string", alg)
		}
		// Verify it is valid hex
		if _, err := hex.DecodeString(result); err != nil {
			t.Errorf("hmacHex(%s) returned invalid hex: %q", alg, result)
		}
	}
}

func TestBufferStartsWith(t *testing.T) {
	tests := []struct {
		name   string
		buf    []byte
		prefix []byte
		want   bool
	}{
		{"match", []byte{0x00, 0x01, 0x02}, []byte{0x00}, true},
		{"no match", []byte{0x01, 0x02, 0x03}, []byte{0x00}, false},
		{"empty prefix", []byte{0x01, 0x02}, []byte{}, true},
		{"prefix longer than buf", []byte{0x01}, []byte{0x01, 0x02}, false},
		{"exact match", []byte{0x00, 0xff}, []byte{0x00, 0xff}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := bufferStartsWith(tt.buf, tt.prefix)
			if got != tt.want {
				t.Errorf("bufferStartsWith(%x, %x) = %v, want %v", tt.buf, tt.prefix, got, tt.want)
			}
		})
	}
}

func TestConstantTimeEqual(t *testing.T) {
	if !constantTimeEqual("abc", "abc") {
		t.Error("identical strings should be equal")
	}
	if constantTimeEqual("abc", "xyz") {
		t.Error("different strings should not be equal")
	}
	if constantTimeEqual("", "a") {
		t.Error("empty and non-empty should not be equal")
	}
}

func TestCanonicalJSON(t *testing.T) {
	input := map[string]interface{}{
		"z": 1,
		"a": 2,
		"m": 3,
	}
	result, err := canonicalJSON(input)
	if err != nil {
		t.Fatalf("canonicalJSON returned error: %v", err)
	}
	// Keys should be sorted: a, m, z
	expected := `{"a":2,"m":3,"z":1}`
	if result != expected {
		t.Errorf("canonicalJSON = %q, want %q", result, expected)
	}
}
