package store

import (
	"errors"
	"testing"
	"time"
)

// newTestPayloadStore creates an in-memory BadgerStore and a PayloadStore
// backed by it. Both are cleaned up when the test finishes.
func newTestPayloadStore(t *testing.T) (*PayloadStore, *BadgerStore) {
	t.Helper()
	bs, err := NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("NewBadgerStore(inMemory) failed: %v", err)
	}
	t.Cleanup(func() { _ = bs.Close() })

	ps := NewPayloadStore(bs)
	return ps, bs
}

// ---------------------------------------------------------------------------
// NewPayloadStore
// ---------------------------------------------------------------------------

func TestNewPayloadStore(t *testing.T) {
	bs, err := NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("NewBadgerStore error: %v", err)
	}
	t.Cleanup(func() { _ = bs.Close() })

	ps := NewPayloadStore(bs)
	if ps == nil {
		t.Fatal("NewPayloadStore returned nil")
	}
}

// ---------------------------------------------------------------------------
// Badger()
// ---------------------------------------------------------------------------

func TestBadger_ReturnsSamePointer(t *testing.T) {
	ps, bs := newTestPayloadStore(t)

	got := ps.Badger()
	if got != bs {
		t.Errorf("Badger() returned %p, want %p (same pointer)", got, bs)
	}
}

// ---------------------------------------------------------------------------
// SaveCaptchaAnswer / GetCaptchaAnswer
// ---------------------------------------------------------------------------

func TestSaveGetCaptchaAnswer_Normal(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	salt := "salt-abc"
	answer := "42"

	if err := ps.SaveCaptchaAnswer(salt, answer, 10*time.Second); err != nil {
		t.Fatalf("SaveCaptchaAnswer error: %v", err)
	}

	got, err := ps.GetCaptchaAnswer(salt)
	if err != nil {
		t.Fatalf("GetCaptchaAnswer error: %v", err)
	}
	if got != answer {
		t.Errorf("GetCaptchaAnswer = %q, want %q", got, answer)
	}
}

func TestGetCaptchaAnswer_NotFound(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	_, err := ps.GetCaptchaAnswer("nonexistent-salt")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("GetCaptchaAnswer(nonexistent) error = %v, want ErrNotFound", err)
	}
}

func TestGetCaptchaAnswer_Expired(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	salt := "expiring-salt"
	// BadgerDB rounds TTL to Unix seconds; use >= 1s for reliable behaviour.
	if err := ps.SaveCaptchaAnswer(salt, "temp-answer", 1*time.Second); err != nil {
		t.Fatalf("SaveCaptchaAnswer error: %v", err)
	}

	// Verify the answer is accessible before expiry.
	got, err := ps.GetCaptchaAnswer(salt)
	if err != nil {
		t.Fatalf("GetCaptchaAnswer before expiry error: %v", err)
	}
	if got != "temp-answer" {
		t.Errorf("GetCaptchaAnswer before expiry = %q, want %q", got, "temp-answer")
	}

	// Wait for TTL to expire.
	time.Sleep(1500 * time.Millisecond)

	_, err = ps.GetCaptchaAnswer(salt)
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("GetCaptchaAnswer after expiry error = %v, want ErrNotFound", err)
	}
}

func TestSaveGetCaptchaAnswer_DifferentSaltsDontInterfere(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	tests := []struct {
		salt   string
		answer string
	}{
		{"salt-1", "answer-one"},
		{"salt-2", "answer-two"},
		{"salt-3", "answer-three"},
	}

	// Save all answers.
	for _, tt := range tests {
		if err := ps.SaveCaptchaAnswer(tt.salt, tt.answer, 10*time.Second); err != nil {
			t.Fatalf("SaveCaptchaAnswer(%q) error: %v", tt.salt, err)
		}
	}

	// Verify each answer is retrieved correctly and independently.
	for _, tt := range tests {
		got, err := ps.GetCaptchaAnswer(tt.salt)
		if err != nil {
			t.Errorf("GetCaptchaAnswer(%q) error: %v", tt.salt, err)
			continue
		}
		if got != tt.answer {
			t.Errorf("GetCaptchaAnswer(%q) = %q, want %q", tt.salt, got, tt.answer)
		}
	}
}

func TestSaveGetCaptchaAnswer_OverwriteSameSalt(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	salt := "overwrite-salt"

	if err := ps.SaveCaptchaAnswer(salt, "first", 10*time.Second); err != nil {
		t.Fatalf("SaveCaptchaAnswer (first) error: %v", err)
	}
	if err := ps.SaveCaptchaAnswer(salt, "second", 10*time.Second); err != nil {
		t.Fatalf("SaveCaptchaAnswer (second) error: %v", err)
	}

	got, err := ps.GetCaptchaAnswer(salt)
	if err != nil {
		t.Fatalf("GetCaptchaAnswer error: %v", err)
	}
	if got != "second" {
		t.Errorf("GetCaptchaAnswer after overwrite = %q, want %q", got, "second")
	}
}

// ---------------------------------------------------------------------------
// MarkPayloadUsed
// ---------------------------------------------------------------------------

func TestMarkPayloadUsed_FirstCallSucceeds(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	err := ps.MarkPayloadUsed("sig-1", "derived-key-1", 10*time.Second)
	if err != nil {
		t.Errorf("first MarkPayloadUsed error: %v", err)
	}
}

func TestMarkPayloadUsed_DuplicateReturnsErrAlreadyUsed(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	sig := "sig-dup"
	derived := "derived-dup"

	if err := ps.MarkPayloadUsed(sig, derived, 10*time.Second); err != nil {
		t.Fatalf("first MarkPayloadUsed error: %v", err)
	}

	err := ps.MarkPayloadUsed(sig, derived, 10*time.Second)
	if !errors.Is(err, ErrAlreadyUsed) {
		t.Errorf("duplicate MarkPayloadUsed error = %v, want ErrAlreadyUsed", err)
	}
}

func TestMarkPayloadUsed_DifferentPayloadsDontInterfere(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	payloads := []struct {
		sig     string
		derived string
	}{
		{"sigA", "keyA"},
		{"sigB", "keyB"},
		{"sigC", "keyC"},
	}

	// Mark all payloads as used.
	for _, p := range payloads {
		if err := ps.MarkPayloadUsed(p.sig, p.derived, 10*time.Second); err != nil {
			t.Errorf("MarkPayloadUsed(%q, %q) first call error: %v", p.sig, p.derived, err)
		}
	}

	// Verify each one is individually blocked on second attempt.
	for _, p := range payloads {
		err := ps.MarkPayloadUsed(p.sig, p.derived, 10*time.Second)
		if !errors.Is(err, ErrAlreadyUsed) {
			t.Errorf("MarkPayloadUsed(%q, %q) second call error = %v, want ErrAlreadyUsed",
				p.sig, p.derived, err)
		}
	}
}

func TestMarkPayloadUsed_SameSigDifferentDerivedKey(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	// Same signature but different derived keys should be independent.
	if err := ps.MarkPayloadUsed("same-sig", "derived-1", 10*time.Second); err != nil {
		t.Fatalf("MarkPayloadUsed (derived-1) error: %v", err)
	}

	// Different derived key should not conflict.
	if err := ps.MarkPayloadUsed("same-sig", "derived-2", 10*time.Second); err != nil {
		t.Errorf("MarkPayloadUsed (derived-2) should succeed, got error: %v", err)
	}

	// Both should now be blocked.
	if err := ps.MarkPayloadUsed("same-sig", "derived-1", 10*time.Second); !errors.Is(err, ErrAlreadyUsed) {
		t.Errorf("duplicate (derived-1) error = %v, want ErrAlreadyUsed", err)
	}
	if err := ps.MarkPayloadUsed("same-sig", "derived-2", 10*time.Second); !errors.Is(err, ErrAlreadyUsed) {
		t.Errorf("duplicate (derived-2) error = %v, want ErrAlreadyUsed", err)
	}
}

// ---------------------------------------------------------------------------
// MarkSignatureUsed
// ---------------------------------------------------------------------------

func TestMarkSignatureUsed_FirstCallSucceeds(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	err := ps.MarkSignatureUsed("sig-hash-1", 10*time.Second)
	if err != nil {
		t.Errorf("first MarkSignatureUsed error: %v", err)
	}
}

func TestMarkSignatureUsed_DuplicateReturnsErrAlreadyUsed(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	hash := "sig-hash-dup"

	if err := ps.MarkSignatureUsed(hash, 10*time.Second); err != nil {
		t.Fatalf("first MarkSignatureUsed error: %v", err)
	}

	err := ps.MarkSignatureUsed(hash, 10*time.Second)
	if !errors.Is(err, ErrAlreadyUsed) {
		t.Errorf("duplicate MarkSignatureUsed error = %v, want ErrAlreadyUsed", err)
	}
}

func TestMarkSignatureUsed_DifferentHashesDontInterfere(t *testing.T) {
	ps, _ := newTestPayloadStore(t)

	hashes := []string{"hash-A", "hash-B", "hash-C"}

	// Mark each signature hash.
	for _, h := range hashes {
		if err := ps.MarkSignatureUsed(h, 10*time.Second); err != nil {
			t.Errorf("MarkSignatureUsed(%q) first call error: %v", h, err)
		}
	}

	// All should be blocked on second attempt.
	for _, h := range hashes {
		err := ps.MarkSignatureUsed(h, 10*time.Second)
		if !errors.Is(err, ErrAlreadyUsed) {
			t.Errorf("MarkSignatureUsed(%q) second call error = %v, want ErrAlreadyUsed", h, err)
		}
	}
}
