package service

import (
	"afcap/lib/tool"
	"afcap/setting"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"afcap/log"
	"afcap/model"
	"afcap/store"

	altcha "afcap/internal/altcha"
	"github.com/google/uuid"
)

const (
	challengeIDDataKey = "challengeId"
	hisScoreDataKey    = "score"
)

var reservedChallengeDataKeys = map[string]struct{}{
	"challengealgorithm": {}, "challengeid": {}, "origin": {}, "score": {},
}

func isReservedChallengeDataKey(key string) bool {
	_, reserved := reservedChallengeDataKeys[strings.ToLower(key)]
	return reserved
}

type ChallengeService struct {
	hmacSecret    string
	hmacKeySecret string
	captchaSvc    *CaptchaService
	store         *store.PayloadStore
	sentinel      *Sentinel
}

func NewChallengeService(captchaSvc *CaptchaService, ps *store.PayloadStore, sentinel *Sentinel) *ChallengeService {
	return &ChallengeService{
		hmacSecret:    setting.Cfg.Altcha.HMACSecret,
		hmacKeySecret: setting.Cfg.Altcha.HMACKeySecret,
		captchaSvc:    captchaSvc,
		store:         ps,
		sentinel:      sentinel,
	}
}

// GenerateHISResponse returns the full ChallengeResponseV2 with HIS info for GET /v1/challenge.
// Does NOT generate a PoW challenge — the widget uses his.url to POST HIS data.
func (cs *ChallengeService) GenerateHISResponse() model.ChallengeResponseV2 {
	baseHost := setting.Cfg.HTTP.BaseHost
	if strings.TrimSpace(baseHost) == "" {
		baseHost = ""
	} else {
		baseHost = tool.ConcatStrings("https://", baseHost)
	}
	hisURL := "/v1/challenge"
	return model.ChallengeResponseV2{
		HIS: &model.HISInfo{URL: tool.ConcatStrings(baseHost, setting.Cfg.HTTP.BasePath, hisURL)},
	}
}

// GenerateChallenge creates a PoW v2 challenge for POST /v1/challenge.
// The optional r (*http.Request) is used by the Sentinel to analyse request headers.
// The optional hisPayload carries behavioural biometrics from the ALTCHA widget.
func (cs *ChallengeService) GenerateChallenge(customParams map[string]string, ipAddress string, r *http.Request, hisPayload *model.HISPayload) (model.ChallengeResponseV2, error) {
	cfg := setting.Cfg.AutoDifficulty
	baseCost := setting.Cfg.Altcha.Cost
	cost := baseCost
	needCaptcha := false

	// HIS scoring — only evaluated when auto_difficulty is enabled.
	hisScore := 0.0
	hisLevel := 0
	hisTh := getHISThresholds(cfg)
	if cfg.Enabled && hisPayload != nil {
		hisScore = ScoreHIS(hisPayload)
		hisLevel = HISPenaltyLevel(hisScore, hisTh)
	}
	// nil payload with auto ON → ScoreHIS(nil) is never called; we set score=1.0 manually.
	if cfg.Enabled && hisPayload == nil {
		hisScore = 1.0
		hisLevel = HISPenaltyLevel(hisScore, hisTh)
	}
	// Monitor mode: log but don't enforce.
	isMonitor := cfg.HISMode == "monitor"

	// Priority: client explicit difficulty=high > auto difficulty > fixed default
	difficulty, hasDifficulty := customParams["difficulty"]

	if hasDifficulty && difficulty == "high" {
		// Client explicitly requests high difficulty — always honor it
		// regardless of whether auto_difficulty is enabled or not.
		needCaptcha = true
		lvl, _ := cs.DetermineLevel(ipAddress)
		if !isMonitor && hisLevel > lvl {
			lvl = hisLevel
		}
		if lvl < 2 {
			lvl = 2
		}
		// Sentinel can further escalate beyond the floor.
		if cs.sentinel != nil && r != nil {
			sentinelLevel, _ := cs.sentinel.AssessRisk(r, ipAddress)
			if sentinelLevel > lvl {
				lvl = sentinelLevel
			}
		}
		multiplier := getTierCostMultiplier(cfg, lvl)
		if multiplier < 1 {
			multiplier = 1
		}
		cost = baseCost * multiplier
	} else if cfg.Enabled {
		// Auto difficulty is ON: determine level by IP frequency.
		lvl, captcha := cs.DetermineLevel(ipAddress)
		if !isMonitor && hisLevel > lvl {
			lvl = hisLevel
		}
		needCaptcha = captcha || (hisPayload == nil && !isMonitor) || (!isMonitor && hisScore >= hisTh.Captcha)

		// Sentinel overlay: header risk, penalty, server load.
		if cs.sentinel != nil && r != nil {
			sentinelLevel, sentinelCaptcha := cs.sentinel.AssessRisk(r, ipAddress)
			if sentinelLevel > lvl {
				lvl = sentinelLevel
			}
			needCaptcha = needCaptcha || sentinelCaptcha
		}

		multiplier := getTierCostMultiplier(cfg, lvl)
		if multiplier < 1 {
			multiplier = 1
		}
		cost = baseCost * multiplier
	}
	// else: auto OFF → fixed base cost, no captcha (HIS also OFF)

	counter := 5000 + rand.IntN(5000)
	algorithm := setting.Cfg.Altcha.Algorithm
	keyLength := setting.Cfg.Altcha.KeyLength
	expiresIn := setting.Cfg.Altcha.ExpiresIn

	challengeID := uuid.NewString()

	// Preserve the legacy flat data format for ordinary custom parameters.
	// Collisions with server-owned fields are discarded so they cannot alter
	// signed challenge metadata.
	data := map[string]interface{}{
		challengeIDDataKey: challengeID,
	}
	for k, v := range customParams {
		if isReservedChallengeDataKey(k) {
			continue
		}
		data[k] = v
	}

	// Embed HIS score into the signed challenge data so verify can read it.
	// The data map is HMAC-signed — the client cannot tamper with it.
	if cfg.Enabled {
		data[hisScoreDataKey] = fmt.Sprintf("%.4f", hisScore)
	}

	expiresAt := time.Now().Add(time.Duration(expiresIn) * time.Second)

	// Determine KDF function
	deriveKey := getDeriveKeyFunc(algorithm)

	challenge, err := altcha.CreateChallenge(altcha.CreateChallengeOptions{
		Algorithm:              algorithm,
		Cost:                   cost,
		KeyLength:              keyLength,
		Counter:                &counter,
		DeriveKey:              deriveKey,
		HMACSignatureSecret:    cs.hmacSecret,
		HMACKeySignatureSecret: cs.hmacKeySecret,
		Data:                   data,
		ExpiresAt:              &expiresAt,
	})
	if err != nil {
		return model.ChallengeResponseV2{}, err
	}

	resp := model.ChallengeResponseV2{
		Parameters: challenge.Parameters,
		Signature:  challenge.Signature,
	}

	// Generate captcha image when needed and persist state for every challenge.
	ttl := time.Duration(expiresIn) * time.Second
	if needCaptcha {
		b64, _, err := cs.captchaSvc.Generate(challengeID, ttl)
		if err != nil {
			return model.ChallengeResponseV2{}, fmt.Errorf("captcha generation failed: %w", err)
		}
		resp.CodeChallenge = &model.CodeChallengeResult{
			Image:  b64,
			Length: -1,
		}
	} else if err := cs.store.SaveChallengeState(challengeID, store.ChallengeState{}, ttl); err != nil {
		return model.ChallengeResponseV2{}, fmt.Errorf("save challenge state: %w", err)
	}

	return resp, nil
}

// conservativeDefaultLevel is returned on error to implement fail-closed behavior.
// Level 2 with captcha ensures security is not degraded when the store is unavailable.
const conservativeDefaultLevel = 2

// DetermineLevel checks the IP request frequency and returns:
//   - level (0-4): the difficulty tier
//   - needCaptcha: whether an image captcha should be included
//
// Captcha rule: no captcha when short window count <= limit AND long window count <= limit.
// PoW difficulty level is determined by the long window request count.
// On store errors, returns a conservative default (level=2, captcha=true) to fail closed.
func (cs *ChallengeService) DetermineLevel(ipAddress string) (level int, needCaptcha bool) {
	cfg := setting.Cfg.AutoDifficulty

	shortWindow := time.Duration(cfg.WindowShort) * time.Second
	longWindow := time.Duration(cfg.WindowLong) * time.Second

	shortKey := fmt.Sprintf("ip:freq:%s:short", ipAddress)
	longKey := fmt.Sprintf("ip:freq:%s:long", ipAddress)

	// Increment counters (current request is counted)
	shortCount, err := cs.store.Badger().IncrementCounter(shortKey, shortWindow)
	if err != nil {
		log.ErrorPrint("IncrementCounter short error: %v", err)
		return conservativeDefaultLevel, true
	}
	longCount, err := cs.store.Badger().IncrementCounter(longKey, longWindow)
	if err != nil {
		// Short counter was already incremented but long failed.
		// Log the drift; use fail-closed with conservative default.
		log.ErrorPrint("IncrementCounter long error: %v (short count already incremented to %d, drift may occur)", err, shortCount)
		return conservativeDefaultLevel, true
	}

	log.DebugPrint("Auto-difficulty: ip=%s, shortCount=%d/%d, longCount=%d/%d",
		ipAddress, shortCount, cfg.WindowShortLimit, longCount, cfg.WindowLongLimit)

	// Captcha rule: no captcha if BOTH windows are within limits
	shortOK := shortCount <= cfg.WindowShortLimit
	longOK := longCount <= cfg.WindowLongLimit
	needCaptcha = !(shortOK && longOK)

	// Determine level based on long window count
	switch {
	case longCount <= cfg.Tier1Threshold:
		level = 0
	case longCount <= cfg.Tier2Threshold:
		level = 1
	case longCount <= cfg.Tier3Threshold:
		level = 2
	case longCount <= cfg.Tier4Threshold:
		level = 3
	default:
		level = 4
	}

	return level, needCaptcha
}

// getTierCostMultiplier returns the cost multiplier for the given difficulty level.
func getTierCostMultiplier(cfg model.AutoDifficultyConfig, level int) int {
	switch level {
	case 0:
		return cfg.Tier0CostMultiplier
	case 1:
		return cfg.Tier1CostMultiplier
	case 2:
		return cfg.Tier2CostMultiplier
	case 3:
		return cfg.Tier3CostMultiplier
	case 4:
		return cfg.Tier4CostMultiplier
	default:
		return 1
	}
}

// getDeriveKeyFunc returns the appropriate KDF based on algorithm name.
func getDeriveKeyFunc(algorithm string) altcha.DeriveKeyFunc {
	switch {
	case strings.HasPrefix(algorithm, "PBKDF2"):
		return altcha.DeriveKeyPBKDF2()
	case strings.HasPrefix(algorithm, "SHA"):
		return altcha.DeriveKeySHA()
	case algorithm == "scrypt":
		return altcha.DeriveKeyScrypt()
	case algorithm == "argon2id":
		return altcha.DeriveKeyArgon2id()
	default:
		return altcha.DeriveKeyPBKDF2()
	}
}

// getHISThresholds extracts HIS thresholds from config, falling back to defaults
// for any zero values (which indicate the config key was not set).
func getHISThresholds(cfg model.AutoDifficultyConfig) HISScoreThresholds {
	th := DefaultHISThresholds()
	if cfg.HISCaptchaThreshold > 0 {
		th.Captcha = cfg.HISCaptchaThreshold
	}
	if cfg.HISSuspectThreshold > 0 {
		th.Suspect = cfg.HISSuspectThreshold
	}
	if cfg.HISBotThreshold > 0 {
		th.Bot = cfg.HISBotThreshold
	}
	return th
}
