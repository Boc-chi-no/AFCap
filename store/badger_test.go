package store

import (
	"bytes"
	"testing"
	"time"

	"github.com/dgraph-io/badger/v4"
)

// newTestBadgerStore creates an in-memory BadgerStore for testing and
// registers its Close method as a cleanup function.
func newTestBadgerStore(t *testing.T) *BadgerStore {
	t.Helper()
	s, err := NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("NewBadgerStore(inMemory) failed: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// ---------------------------------------------------------------------------
// NewBadgerStore
// ---------------------------------------------------------------------------

func TestNewBadgerStore_InMemory(t *testing.T) {
	s, err := NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("NewBadgerStore(inMemory=true) error: %v", err)
	}
	if s == nil {
		t.Fatal("expected non-nil BadgerStore")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
}

func TestNewBadgerStore_Disk(t *testing.T) {
	dir := t.TempDir()
	s, err := NewBadgerStore(dir, false)
	if err != nil {
		t.Fatalf("NewBadgerStore(disk) error: %v", err)
	}
	if s == nil {
		t.Fatal("expected non-nil BadgerStore")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Set / Get
// ---------------------------------------------------------------------------

func TestSetGet(t *testing.T) {
	s := newTestBadgerStore(t)

	tests := []struct {
		name  string
		key   string
		value []byte
		ttl   time.Duration
	}{
		{"simple string", "key1", []byte("value1"), 0},
		{"empty value", "key_empty", []byte(""), 0},
		{"binary data", "key_bin", []byte{0x00, 0xFF, 0x01, 0xFE}, 0},
		{"with TTL", "key_ttl", []byte("expires_later"), 10 * time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := s.Set(tt.key, tt.value, tt.ttl); err != nil {
				t.Fatalf("Set(%q) error: %v", tt.key, err)
			}
			got, err := s.Get(tt.key)
			if err != nil {
				t.Fatalf("Get(%q) error: %v", tt.key, err)
			}
			if !bytes.Equal(got, tt.value) {
				t.Errorf("Get(%q) = %q, want %q", tt.key, got, tt.value)
			}
		})
	}
}

func TestGet_NonExistentKey(t *testing.T) {
	s := newTestBadgerStore(t)

	_, err := s.Get("does_not_exist")
	if err != badger.ErrKeyNotFound {
		t.Errorf("Get(non-existent) error = %v, want badger.ErrKeyNotFound", err)
	}
}

func TestSet_OverwriteExistingKey(t *testing.T) {
	s := newTestBadgerStore(t)

	if err := s.Set("ow", []byte("first"), 0); err != nil {
		t.Fatalf("Set error: %v", err)
	}
	if err := s.Set("ow", []byte("second"), 0); err != nil {
		t.Fatalf("Set (overwrite) error: %v", err)
	}

	got, err := s.Get("ow")
	if err != nil {
		t.Fatalf("Get error: %v", err)
	}
	if !bytes.Equal(got, []byte("second")) {
		t.Errorf("Get after overwrite = %q, want %q", got, "second")
	}
}

func TestSet_WithTTL_ReadBeforeExpiry(t *testing.T) {
	s := newTestBadgerStore(t)

	if err := s.Set("ttl_key", []byte("alive"), 10*time.Second); err != nil {
		t.Fatalf("Set error: %v", err)
	}

	got, err := s.Get("ttl_key")
	if err != nil {
		t.Fatalf("Get before expiry error: %v", err)
	}
	if !bytes.Equal(got, []byte("alive")) {
		t.Errorf("Get before expiry = %q, want %q", got, "alive")
	}
}

func TestSet_WithTTL_Expires(t *testing.T) {
	s := newTestBadgerStore(t)

	// BadgerDB stores expiry as Unix seconds, so TTL must be >= 1s for
	// reliable behaviour (sub-second values can round down and expire immediately).
	if err := s.Set("expire_key", []byte("temp"), 1*time.Second); err != nil {
		t.Fatalf("Set error: %v", err)
	}

	// Verify accessible before expiry.
	got, err := s.Get("expire_key")
	if err != nil {
		t.Fatalf("Get before expiry error: %v", err)
	}
	if !bytes.Equal(got, []byte("temp")) {
		t.Errorf("Get before expiry = %q, want %q", got, "temp")
	}

	// Wait for expiry.
	time.Sleep(1500 * time.Millisecond)

	_, err = s.Get("expire_key")
	if err != badger.ErrKeyNotFound {
		t.Errorf("Get after expiry error = %v, want badger.ErrKeyNotFound", err)
	}
}

// ---------------------------------------------------------------------------
// IncrementCounter
// ---------------------------------------------------------------------------

func TestIncrementCounter_NewKeyReturns1(t *testing.T) {
	s := newTestBadgerStore(t)

	count, err := s.IncrementCounter("counter_new", 5*time.Second)
	if err != nil {
		t.Fatalf("IncrementCounter error: %v", err)
	}
	if count != 1 {
		t.Errorf("first increment = %d, want 1", count)
	}
}

func TestIncrementCounter_ConsecutiveCalls(t *testing.T) {
	s := newTestBadgerStore(t)

	key := "counter_seq"
	window := 5 * time.Second

	for i := 1; i <= 5; i++ {
		count, err := s.IncrementCounter(key, window)
		if err != nil {
			t.Fatalf("IncrementCounter call %d error: %v", i, err)
		}
		if count != i {
			t.Errorf("IncrementCounter call %d = %d, want %d", i, count, i)
		}
	}
}

func TestIncrementCounter_AfterTTLExpiryResetsTo1(t *testing.T) {
	s := newTestBadgerStore(t)

	key := "counter_reset"
	// BadgerDB rounds TTL to Unix seconds; use >= 1s for reliable expiry.
	window := 1 * time.Second

	// Increment a few times to build up the counter.
	for i := 0; i < 3; i++ {
		if _, err := s.IncrementCounter(key, window); err != nil {
			t.Fatalf("IncrementCounter error: %v", err)
		}
	}

	// Verify counter is at 3.
	count, err := s.GetCounter(key)
	if err != nil {
		t.Fatalf("GetCounter error: %v", err)
	}
	if count != 3 {
		t.Fatalf("GetCounter before expiry = %d, want 3", count)
	}

	// Wait for TTL expiry.
	time.Sleep(1500 * time.Millisecond)

	// Next increment should reset to 1.
	count, err = s.IncrementCounter(key, window)
	if err != nil {
		t.Fatalf("IncrementCounter after expiry error: %v", err)
	}
	if count != 1 {
		t.Errorf("IncrementCounter after TTL expiry = %d, want 1", count)
	}
}

func TestIncrementCounter_TTLPreservedForExistingKeys(t *testing.T) {
	s := newTestBadgerStore(t)

	key := "counter_ttl_preserve"
	// Use whole-second durations since BadgerDB rounds TTL to Unix seconds.
	window := 2 * time.Second

	// First increment: creates key with full 2s TTL.
	count, err := s.IncrementCounter(key, window)
	if err != nil {
		t.Fatalf("first IncrementCounter error: %v", err)
	}
	if count != 1 {
		t.Fatalf("first increment = %d, want 1", count)
	}

	// Wait 1s (roughly half the window).
	time.Sleep(1 * time.Second)

	// Second increment: must preserve remaining TTL (~1s), NOT reset to 2s.
	count, err = s.IncrementCounter(key, window)
	if err != nil {
		t.Fatalf("second IncrementCounter error: %v", err)
	}
	if count != 2 {
		t.Fatalf("second increment = %d, want 2", count)
	}

	// Key should still be readable immediately after the second increment.
	val, err := s.Get(key)
	if err != nil {
		t.Fatalf("Get immediately after second increment error: %v", err)
	}
	if string(val) != "2" {
		t.Errorf("value after second increment = %q, want %q", string(val), "2")
	}

	// The remaining TTL should be ~1s. Wait 1.5s more.
	// If TTL was correctly preserved the key should have expired.
	// If TTL was wrongly reset to the full 2s the key would still be alive.
	time.Sleep(1500 * time.Millisecond)

	gotCount, err := s.GetCounter(key)
	if err != nil {
		t.Fatalf("GetCounter error: %v", err)
	}
	if gotCount != 0 {
		t.Errorf("counter = %d after preserved TTL should have expired (want 0); "+
			"TTL may have been reset to full window", gotCount)
	}
}

// ---------------------------------------------------------------------------
// GetCounter
// ---------------------------------------------------------------------------

func TestGetCounter(t *testing.T) {
	s := newTestBadgerStore(t)

	key := "gcounter"
	window := 5 * time.Second

	// Increment 3 times.
	for i := 0; i < 3; i++ {
		if _, err := s.IncrementCounter(key, window); err != nil {
			t.Fatalf("IncrementCounter error: %v", err)
		}
	}

	count, err := s.GetCounter(key)
	if err != nil {
		t.Fatalf("GetCounter error: %v", err)
	}
	if count != 3 {
		t.Errorf("GetCounter = %d, want 3", count)
	}
}

func TestGetCounter_NonExistentKey(t *testing.T) {
	s := newTestBadgerStore(t)

	count, err := s.GetCounter("no_such_counter")
	if err != nil {
		t.Fatalf("GetCounter error: %v", err)
	}
	if count != 0 {
		t.Errorf("GetCounter(non-existent) = %d, want 0", count)
	}
}

// ---------------------------------------------------------------------------
// Close
// ---------------------------------------------------------------------------

func TestClose_OperationsErrorAfterClose(t *testing.T) {
	s, err := NewBadgerStore("", true)
	if err != nil {
		t.Fatalf("NewBadgerStore error: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	// All operations should fail after close.
	if _, err := s.Get("key"); err == nil {
		t.Error("Get after Close: expected error, got nil")
	}
	if err := s.Set("key", []byte("val"), 0); err == nil {
		t.Error("Set after Close: expected error, got nil")
	}
	if _, err := s.IncrementCounter("key", time.Second); err == nil {
		t.Error("IncrementCounter after Close: expected error, got nil")
	}
	if _, err := s.GetCounter("key"); err == nil {
		t.Error("GetCounter after Close: expected error, got nil")
	}
}
