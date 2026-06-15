package altcha

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// ---------------------------------------------------------------------------
// DeriveKeySHA
// ---------------------------------------------------------------------------

func TestDeriveKeySHA_SHA256_BasicOutput(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "SHA-256",
		Cost:      100,
		KeyLength: 32,
	}
	salt, _ := hex.DecodeString("abcdef0123456789abcdef01")
	password := []byte("test-password")

	fn := DeriveKeySHA()
	key, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("DeriveKeySHA returned error: %v", err)
	}
	if len(key) == 0 {
		t.Fatal("derived key should not be empty")
	}
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32", len(key))
	}
}

func TestDeriveKeySHA_SHA512_BasicOutput(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "SHA-512",
		Cost:      100,
		KeyLength: 64,
	}
	salt := []byte("test-salt-1234")
	password := []byte("test-password")

	fn := DeriveKeySHA()
	key, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("DeriveKeySHA returned error: %v", err)
	}
	if len(key) != 64 {
		t.Errorf("derived key length = %d, want 64", len(key))
	}
}

func TestDeriveKeySHA_SHA384_BasicOutput(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "SHA-384",
		Cost:      100,
		KeyLength: 48,
	}
	salt := []byte("test-salt-1234")
	password := []byte("test-password")

	fn := DeriveKeySHA()
	key, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("DeriveKeySHA returned error: %v", err)
	}
	if len(key) != 48 {
		t.Errorf("derived key length = %d, want 48", len(key))
	}
}

func TestDeriveKeySHA_Deterministic(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "SHA-256",
		Cost:      100,
		KeyLength: 32,
	}
	salt := []byte("same-salt-value")
	password := []byte("same-password")

	fn := DeriveKeySHA()
	key1, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("first derivation failed: %v", err)
	}
	key2, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("second derivation failed: %v", err)
	}

	if !bytes.Equal(key1, key2) {
		t.Error("same inputs should produce identical outputs")
	}
}

func TestDeriveKeySHA_DifferentSalts(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "SHA-256",
		Cost:      100,
		KeyLength: 32,
	}
	password := []byte("same-password")

	fn := DeriveKeySHA()
	key1, err := fn(params, []byte("salt-aaa"), password)
	if err != nil {
		t.Fatalf("derivation with salt-aaa failed: %v", err)
	}
	key2, err := fn(params, []byte("salt-bbb"), password)
	if err != nil {
		t.Fatalf("derivation with salt-bbb failed: %v", err)
	}

	if bytes.Equal(key1, key2) {
		t.Error("different salts should produce different outputs")
	}
}

func TestDeriveKeySHA_UnsupportedAlgorithm(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "MD5",
		Cost:      1,
		KeyLength: 16,
	}
	fn := DeriveKeySHA()
	_, err := fn(params, []byte("salt"), []byte("pass"))
	if err == nil {
		t.Error("expected error for unsupported algorithm")
	}
}

func TestDeriveKeySHA_DefaultAlgorithm(t *testing.T) {
	// Empty algorithm should default to SHA-256
	params := ChallengeParameters{
		Algorithm: "",
		Cost:      10,
		KeyLength: 32,
	}
	fn := DeriveKeySHA()
	key, err := fn(params, []byte("salt"), []byte("pass"))
	if err != nil {
		t.Fatalf("DeriveKeySHA with empty algorithm returned error: %v", err)
	}
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32", len(key))
	}
}

func TestDeriveKeySHA_KeyLengthCapped(t *testing.T) {
	// Request more bytes than SHA-256 can produce (32 bytes)
	params := ChallengeParameters{
		Algorithm: "SHA-256",
		Cost:      10,
		KeyLength: 128, // more than sha256 output
	}
	fn := DeriveKeySHA()
	key, err := fn(params, []byte("salt"), []byte("pass"))
	if err != nil {
		t.Fatalf("DeriveKeySHA returned error: %v", err)
	}
	// Should be capped to the hash output size (32 for SHA-256)
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32 (capped to hash output)", len(key))
	}
}

// ---------------------------------------------------------------------------
// DeriveKeyPBKDF2
// ---------------------------------------------------------------------------

func TestDeriveKeyPBKDF2_SHA256_BasicOutput(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "PBKDF2/SHA-256",
		Cost:      100,
		KeyLength: 32,
	}
	salt := []byte("test-salt-pbkdf2")
	password := []byte("test-password")

	fn := DeriveKeyPBKDF2()
	key, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("DeriveKeyPBKDF2 returned error: %v", err)
	}
	if len(key) == 0 {
		t.Fatal("derived key should not be empty")
	}
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32", len(key))
	}
}

func TestDeriveKeyPBKDF2_SHA512_BasicOutput(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "PBKDF2/SHA-512",
		Cost:      100,
		KeyLength: 64,
	}
	salt := []byte("test-salt-pbkdf2")
	password := []byte("test-password")

	fn := DeriveKeyPBKDF2()
	key, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("DeriveKeyPBKDF2 returned error: %v", err)
	}
	if len(key) != 64 {
		t.Errorf("derived key length = %d, want 64", len(key))
	}
}

func TestDeriveKeyPBKDF2_SHA384_BasicOutput(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "PBKDF2/SHA-384",
		Cost:      100,
		KeyLength: 48,
	}
	salt := []byte("test-salt-pbkdf2")
	password := []byte("test-password")

	fn := DeriveKeyPBKDF2()
	key, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("DeriveKeyPBKDF2 returned error: %v", err)
	}
	if len(key) != 48 {
		t.Errorf("derived key length = %d, want 48", len(key))
	}
}

func TestDeriveKeyPBKDF2_Deterministic(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "PBKDF2/SHA-256",
		Cost:      100,
		KeyLength: 32,
	}
	salt := []byte("same-salt")
	password := []byte("same-password")

	fn := DeriveKeyPBKDF2()
	key1, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("first derivation failed: %v", err)
	}
	key2, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("second derivation failed: %v", err)
	}

	if !bytes.Equal(key1, key2) {
		t.Error("same inputs should produce identical outputs")
	}
}

func TestDeriveKeyPBKDF2_DifferentSalts(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "PBKDF2/SHA-256",
		Cost:      100,
		KeyLength: 32,
	}
	password := []byte("same-password")

	fn := DeriveKeyPBKDF2()
	key1, err := fn(params, []byte("salt-aaa"), password)
	if err != nil {
		t.Fatalf("derivation with salt-aaa failed: %v", err)
	}
	key2, err := fn(params, []byte("salt-bbb"), password)
	if err != nil {
		t.Fatalf("derivation with salt-bbb failed: %v", err)
	}

	if bytes.Equal(key1, key2) {
		t.Error("different salts should produce different outputs")
	}
}

func TestDeriveKeyPBKDF2_UnsupportedAlgorithm(t *testing.T) {
	params := ChallengeParameters{
		Algorithm: "PBKDF2/MD5",
		Cost:      10,
		KeyLength: 16,
	}
	fn := DeriveKeyPBKDF2()
	_, err := fn(params, []byte("salt"), []byte("pass"))
	if err == nil {
		t.Error("expected error for unsupported PBKDF2 algorithm")
	}
}

func TestDeriveKeyPBKDF2_DefaultAlgorithm(t *testing.T) {
	// Empty algorithm should default to PBKDF2/SHA-256
	params := ChallengeParameters{
		Algorithm: "",
		Cost:      100,
		KeyLength: 32,
	}
	fn := DeriveKeyPBKDF2()
	key, err := fn(params, []byte("salt"), []byte("pass"))
	if err != nil {
		t.Fatalf("DeriveKeyPBKDF2 with empty algorithm returned error: %v", err)
	}
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32", len(key))
	}
}

// ---------------------------------------------------------------------------
// DeriveKeyScrypt
// ---------------------------------------------------------------------------

func TestDeriveKeyScrypt_BasicOutput(t *testing.T) {
	params := ChallengeParameters{
		Cost:        2, // N=2
		MemoryCost:  1, // r=1
		Parallelism: 1, // p=1
		KeyLength:   32,
	}
	salt := []byte("test-salt-scrypt")
	password := []byte("test-password")

	fn := DeriveKeyScrypt()
	key, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("DeriveKeyScrypt returned error: %v", err)
	}
	if len(key) == 0 {
		t.Fatal("derived key should not be empty")
	}
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32", len(key))
	}
}

func TestDeriveKeyScrypt_Deterministic(t *testing.T) {
	params := ChallengeParameters{
		Cost:        2,
		MemoryCost:  1,
		Parallelism: 1,
		KeyLength:   32,
	}
	salt := []byte("same-salt")
	password := []byte("same-password")

	fn := DeriveKeyScrypt()
	key1, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("first derivation failed: %v", err)
	}
	key2, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("second derivation failed: %v", err)
	}

	if !bytes.Equal(key1, key2) {
		t.Error("same inputs should produce identical outputs")
	}
}

func TestDeriveKeyScrypt_DifferentSalts(t *testing.T) {
	params := ChallengeParameters{
		Cost:        2,
		MemoryCost:  1,
		Parallelism: 1,
		KeyLength:   32,
	}
	password := []byte("same-password")

	fn := DeriveKeyScrypt()
	key1, err := fn(params, []byte("salt-aaa"), password)
	if err != nil {
		t.Fatalf("derivation with salt-aaa failed: %v", err)
	}
	key2, err := fn(params, []byte("salt-bbb"), password)
	if err != nil {
		t.Fatalf("derivation with salt-bbb failed: %v", err)
	}

	if bytes.Equal(key1, key2) {
		t.Error("different salts should produce different outputs")
	}
}

func TestDeriveKeyScrypt_DefaultParameters(t *testing.T) {
	// Zero values should get safe defaults (N=16384, r=8, p=1)
	// We only test that the function does not error; we do not assert speed
	params := ChallengeParameters{
		Cost:        0, // defaults to 16384
		MemoryCost:  0, // defaults to 8
		Parallelism: 0, // defaults to 1
		KeyLength:   32,
	}
	fn := DeriveKeyScrypt()
	key, err := fn(params, []byte("salt"), []byte("pass"))
	if err != nil {
		t.Fatalf("DeriveKeyScrypt with defaults returned error: %v", err)
	}
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32", len(key))
	}
}

// ---------------------------------------------------------------------------
// DeriveKeyArgon2id
// ---------------------------------------------------------------------------

func TestDeriveKeyArgon2id_BasicOutput(t *testing.T) {
	params := ChallengeParameters{
		Cost:        1,    // iterations
		MemoryCost:  1024, // 1 MiB
		Parallelism: 1,
		KeyLength:   32,
	}
	salt := []byte("test-salt-argon2")
	password := []byte("test-password")

	fn := DeriveKeyArgon2id()
	key, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("DeriveKeyArgon2id returned error: %v", err)
	}
	if len(key) == 0 {
		t.Fatal("derived key should not be empty")
	}
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32", len(key))
	}
}

func TestDeriveKeyArgon2id_Deterministic(t *testing.T) {
	params := ChallengeParameters{
		Cost:        1,
		MemoryCost:  1024,
		Parallelism: 1,
		KeyLength:   32,
	}
	salt := []byte("same-salt")
	password := []byte("same-password")

	fn := DeriveKeyArgon2id()
	key1, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("first derivation failed: %v", err)
	}
	key2, err := fn(params, salt, password)
	if err != nil {
		t.Fatalf("second derivation failed: %v", err)
	}

	if !bytes.Equal(key1, key2) {
		t.Error("same inputs should produce identical outputs")
	}
}

func TestDeriveKeyArgon2id_DifferentSalts(t *testing.T) {
	params := ChallengeParameters{
		Cost:        1,
		MemoryCost:  1024,
		Parallelism: 1,
		KeyLength:   32,
	}
	password := []byte("same-password")

	fn := DeriveKeyArgon2id()
	key1, err := fn(params, []byte("salt-aaa-000"), password)
	if err != nil {
		t.Fatalf("derivation with salt-aaa-000 failed: %v", err)
	}
	key2, err := fn(params, []byte("salt-bbb-111"), password)
	if err != nil {
		t.Fatalf("derivation with salt-bbb-111 failed: %v", err)
	}

	if bytes.Equal(key1, key2) {
		t.Error("different salts should produce different outputs")
	}
}

func TestDeriveKeyArgon2id_DefaultParameters(t *testing.T) {
	// Zero values should get safe defaults (t=1, m=65536, p=1)
	params := ChallengeParameters{
		Cost:        0, // defaults to 1
		MemoryCost:  0, // defaults to 65536
		Parallelism: 0, // defaults to 1
		KeyLength:   32,
	}
	fn := DeriveKeyArgon2id()
	key, err := fn(params, []byte("test-salt-1234"), []byte("pass"))
	if err != nil {
		t.Fatalf("DeriveKeyArgon2id with defaults returned error: %v", err)
	}
	if len(key) != 32 {
		t.Errorf("derived key length = %d, want 32", len(key))
	}
}

func TestDeriveKeyArgon2id_DifferentPasswords(t *testing.T) {
	params := ChallengeParameters{
		Cost:        1,
		MemoryCost:  1024,
		Parallelism: 1,
		KeyLength:   32,
	}
	salt := []byte("same-salt")

	fn := DeriveKeyArgon2id()
	key1, err := fn(params, salt, []byte("password-alpha"))
	if err != nil {
		t.Fatalf("derivation with password-alpha failed: %v", err)
	}
	key2, err := fn(params, salt, []byte("password-bravo"))
	if err != nil {
		t.Fatalf("derivation with password-bravo failed: %v", err)
	}

	if bytes.Equal(key1, key2) {
		t.Error("different passwords should produce different outputs")
	}
}
