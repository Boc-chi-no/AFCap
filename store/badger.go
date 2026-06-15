package store

import (
	"fmt"
	"time"

	"afcap/log"

	"github.com/dgraph-io/badger/v4"
)

type BadgerStore struct {
	db   *badger.DB
	done chan struct{}
}

func NewBadgerStore(path string, inMemory bool) (*BadgerStore, error) {
	opts := badger.DefaultOptions(path)
	if inMemory {
		opts = badger.DefaultOptions("").WithInMemory(true)
	}
	opts.Logger = nil // Use our own logger

	db, err := badger.Open(opts)
	if err != nil {
		return nil, err
	}

	store := &BadgerStore{db: db, done: make(chan struct{})}
	go store.cleanupLoop()
	return store, nil
}

func (s *BadgerStore) Set(key string, value []byte, ttl time.Duration) error {
	return s.db.Update(func(txn *badger.Txn) error {
		e := badger.NewEntry([]byte(key), value)
		if ttl > 0 {
			e = e.WithTTL(ttl)
		}
		return txn.SetEntry(e)
	})
}

func (s *BadgerStore) Get(key string) ([]byte, error) {
	var val []byte
	err := s.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get([]byte(key))
		if err != nil {
			return err
		}
		val, err = item.ValueCopy(nil)
		return err
	})
	return val, err
}

func (s *BadgerStore) cleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			if err := s.db.RunValueLogGC(0.5); err != nil && err != badger.ErrNoRewrite {
				log.DebugPrint("BadgerDB GC: %v", err)
			}
		}
	}
}

func (s *BadgerStore) Close() error {
	close(s.done)
	return s.db.Close()
}

// maxRetries is the maximum number of retries for BadgerDB transaction conflicts.
const maxRetries = 3

// IncrementCounter atomically increments a counter key.
// If the key already exists, the existing TTL is preserved.
// If the key does not exist, it is created with the given TTL.
// Returns the new counter value after increment.
// Retries up to maxRetries times on transaction conflicts.
func (s *BadgerStore) IncrementCounter(key string, window time.Duration) (int, error) {
	var newCount int
	for attempt := 0; attempt <= maxRetries; attempt++ {
		err := s.db.Update(func(txn *badger.Txn) error {
			item, err := txn.Get([]byte(key))
			if err == badger.ErrKeyNotFound {
				// Key does not exist: create with count=1 and full TTL
				newCount = 1
				e := badger.NewEntry([]byte(key), []byte(fmt.Sprintf("%d", newCount))).WithTTL(window)
				return txn.SetEntry(e)
			}
			if err != nil {
				return err
			}

			// Key exists: read current value
			var currentCount int
			if err := item.Value(func(val []byte) error {
				if _, err := fmt.Sscanf(string(val), "%d", &currentCount); err != nil {
					return fmt.Errorf("corrupt counter value for key %q: %w", key, err)
				}
				return nil
			}); err != nil {
				return err
			}

			// Calculate remaining TTL
			expiresAt := item.ExpiresAt()
			remaining := time.Until(time.Unix(int64(expiresAt), 0))
			if remaining <= 0 {
				remaining = window
			}

			// Write incremented value with preserved TTL
			newCount = currentCount + 1
			e := badger.NewEntry([]byte(key), []byte(fmt.Sprintf("%d", newCount))).WithTTL(remaining)
			return txn.SetEntry(e)
		})
		if err == nil {
			return newCount, nil
		}
		// Only retry on transaction conflicts
		if err != badger.ErrConflict {
			return 0, err
		}
		log.DebugPrint("IncrementCounter: transaction conflict on attempt %d for key %q, retrying...", attempt+1, key)
	}
	return 0, fmt.Errorf("IncrementCounter: exceeded %d retries for key %q", maxRetries, key)
}

// GetAndDelete atomically reads and deletes a key in a single transaction.
// Returns the value and nil on success.
// Returns nil and ErrKeyNotFound if the key does not exist.
func (s *BadgerStore) GetAndDelete(key string) ([]byte, error) {
	var val []byte
	err := s.db.Update(func(txn *badger.Txn) error {
		item, err := txn.Get([]byte(key))
		if err != nil {
			return err
		}
		val, err = item.ValueCopy(nil)
		if err != nil {
			return err
		}
		return txn.Delete([]byte(key))
	})
	return val, err
}

// CheckAndSet atomically checks if a key exists; if it does, returns inserted=false.
// If it does not exist, sets the key with the given value and TTL, returns inserted=true.
// This prevents TOCTOU races in replay-protection scenarios.
// Retries up to maxRetries times on transaction conflicts.
func (s *BadgerStore) CheckAndSet(key string, value []byte, ttl time.Duration) (inserted bool, err error) {
	for attempt := 0; attempt <= maxRetries; attempt++ {
		var didInsert bool
		err = s.db.Update(func(txn *badger.Txn) error {
			_, err := txn.Get([]byte(key))
			if err == nil {
				// Key already exists — not inserted
				didInsert = false
				return nil
			}
			if err != badger.ErrKeyNotFound {
				return err
			}
			// Key does not exist: insert it
			e := badger.NewEntry([]byte(key), value)
			if ttl > 0 {
				e = e.WithTTL(ttl)
			}
			didInsert = true
			return txn.SetEntry(e)
		})
		if err == nil {
			return didInsert, nil
		}
		if err != badger.ErrConflict {
			return false, err
		}
		log.DebugPrint("CheckAndSet: transaction conflict on attempt %d for key %q, retrying...", attempt+1, key)
	}
	return false, fmt.Errorf("CheckAndSet: exceeded %d retries for key %q", maxRetries, key)
}

// GetCounter reads the current value of a counter key.
// Returns 0 if the key does not exist or has expired.
func (s *BadgerStore) GetCounter(key string) (int, error) {
	val, err := s.Get(key)
	if err != nil {
		if err == badger.ErrKeyNotFound {
			return 0, nil
		}
		return 0, err
	}
	var count int
	if _, err := fmt.Sscanf(string(val), "%d", &count); err != nil {
		return 0, fmt.Errorf("corrupt counter value for key %q: %w", key, err)
	}
	return count, nil
}
