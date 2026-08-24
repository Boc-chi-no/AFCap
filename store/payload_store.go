package store

import (
	"encoding/json"
	"errors"
	"time"

	"afcap/log"

	"github.com/dgraph-io/badger/v4"
)

var (
	ErrAlreadyUsed = errors.New("payload already used")
	ErrNotFound    = errors.New("key not found")
)

type PayloadStore struct {
	store *BadgerStore
}

type ChallengeState struct {
	CaptchaRequired bool   `json:"captchaRequired"`
	CaptchaAnswer   string `json:"captchaAnswer,omitempty"`
}

func NewPayloadStore(s *BadgerStore) *PayloadStore {
	return &PayloadStore{store: s}
}

// Badger returns the underlying BadgerStore for direct access
// (e.g. IP frequency counters used by auto-difficulty).
func (ps *PayloadStore) Badger() *BadgerStore {
	return ps.store
}

// SaveCaptchaAnswer stores a captcha answer with TTL.
func (ps *PayloadStore) SaveCaptchaAnswer(salt, answer string, ttl time.Duration) error {
	key := "captcha:" + salt
	log.DebugPrint("Saving captcha answer for salt=%s, ttl=%v", salt, ttl)
	return ps.store.Set(key, []byte(answer), ttl)
}

// GetCaptchaAnswer retrieves and deletes a captcha answer (one-time use).
func (ps *PayloadStore) GetCaptchaAnswer(salt string) (string, error) {
	key := "captcha:" + salt
	val, err := ps.store.GetAndDelete(key)
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return "", ErrNotFound
		}
		return "", err
	}
	return string(val), nil
}

// SaveChallengeState stores server-side state for a signed challenge ID.
func (ps *PayloadStore) SaveChallengeState(id string, state ChallengeState, ttl time.Duration) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return ps.store.Set("challenge:"+id, data, ttl)
}

// GetChallengeState retrieves server-side state for a signed challenge ID.
func (ps *PayloadStore) GetChallengeState(id string) (ChallengeState, error) {
	data, err := ps.store.Get("challenge:" + id)
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return ChallengeState{}, ErrNotFound
		}
		return ChallengeState{}, err
	}

	var state ChallengeState
	if err := json.Unmarshal(data, &state); err != nil {
		return ChallengeState{}, err
	}
	return state, nil
}

// MarkPayloadUsed records a signed challenge ID as used to prevent replay attacks.
// Returns ErrAlreadyUsed if the payload was previously consumed.
// Uses a single atomic transaction to prevent TOCTOU races.
func (ps *PayloadStore) MarkPayloadUsed(challengeID string, ttl time.Duration) error {
	key := "used:" + challengeID
	inserted, err := ps.store.CheckAndSet(key, []byte("1"), ttl)
	if err != nil {
		return err
	}
	if !inserted {
		return ErrAlreadyUsed
	}
	return nil
}

// MarkSignatureUsed records a server signature payload as verified.
// Returns ErrAlreadyUsed if already verified.
// Uses a single atomic transaction to prevent TOCTOU races.
func (ps *PayloadStore) MarkSignatureUsed(signatureHash string, ttl time.Duration) error {
	key := "sig_used:" + signatureHash

	inserted, err := ps.store.CheckAndSet(key, []byte("1"), ttl)
	if err != nil {
		return err
	}
	if !inserted {
		return ErrAlreadyUsed
	}
	return nil
}
