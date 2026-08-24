package service

import (
	"afcap/setting"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"afcap/log"
	"afcap/model"
	"afcap/store"

	altcha "afcap/internal/altcha"

	"github.com/google/uuid"
)

type VerifyService struct {
	hmacSecret    string
	hmacKeySecret string
	store         *store.PayloadStore
}

func NewVerifyService(ps *store.PayloadStore) *VerifyService {
	return &VerifyService{
		hmacSecret:    setting.Cfg.Altcha.HMACSecret,
		hmacKeySecret: setting.Cfg.Altcha.HMACKeySecret,
		store:         ps,
	}
}

// Verify processes the client's ALTCHA payload submission.
func (vs *VerifyService) Verify(req model.VerifyRequest, ipAddress, origin string) (model.VerifyResponse, error) {
	// 1. Parse payload
	payload, err := parsePayload(req.Payload)
	if err != nil {
		log.DebugPrint("Payload parse error: %v", err)
		return vs.failResponse("INVALID_PAYLOAD", "Invalid payload format"), nil
	}

	// 2. Verify PoW solution
	algorithm := payload.Challenge.Parameters.Algorithm
	deriveKey := getDeriveKeyFunc(algorithm)

	result, err := altcha.VerifySolution(altcha.VerifySolutionOptions{
		Challenge:              payload.Challenge,
		Solution:               payload.Solution,
		DeriveKey:              deriveKey,
		HMACSignatureSecret:    vs.hmacSecret,
		HMACKeySignatureSecret: vs.hmacKeySecret,
	})
	if err != nil {
		log.ErrorPrint("VerifySolution error: %v", err)
		return vs.failResponse("VERIFICATION_ERROR", "Verification failed"), nil
	}

	if result.Expired {
		return vs.failResponse("CHALLENGE_EXPIRED", "Challenge has expired"), nil
	}

	if !result.Verified {
		return vs.failResponse("INVALID_SOLUTION", "Invalid PoW solution"), nil
	}

	// 3. Resolve server-side state using the ID covered by the challenge HMAC.
	challengeID, ok := challengeDataString(payload.Challenge.Parameters.Data, challengeIDDataKey)
	if !ok || challengeID == "" {
		return vs.failResponse("INVALID_CHALLENGE", "Challenge ID is missing"), nil
	}
	challengeState, err := vs.store.GetChallengeState(challengeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return vs.failResponse("CHALLENGE_EXPIRED", "Challenge state expired or not found"), nil
		}
		return vs.failResponse("INTERNAL_ERROR", "Internal error"), nil
	}

	if challengeState.CaptchaRequired {
		if strings.TrimSpace(req.Code) == "" {
			return vs.failResponse("CAPTCHA_REQUIRED", "Captcha answer is required"), nil
		}
		if strings.TrimSpace(req.Code) != strings.TrimSpace(challengeState.CaptchaAnswer) {
			return vs.failResponse("CAPTCHA_INCORRECT", "Incorrect captcha answer"), nil
		}
	}

	// 4. Replay protection
	ttl := time.Duration(setting.Cfg.Altcha.ExpiresIn) * time.Second
	if err := vs.store.MarkPayloadUsed(challengeID, ttl); err != nil {
		if errors.Is(err, store.ErrAlreadyUsed) {
			return vs.failResponse("PAYLOAD_ALREADY_USED", "This payload has already been verified"), nil
		}
		return vs.failResponse("INTERNAL_ERROR", "Internal error"), nil
	}

	// 5. Build verificationData (URL-encoded)
	expireAt := time.Now().Add(ttl).Unix()

	params := url.Values{}
	params.Set("verified", "true")
	params.Set("challengeAlgorithm", algorithm)
	params.Set("expire", strconv.FormatInt(expireAt, 10))
	params.Set("challengeId", challengeID)
	params.Set("ipAddress", ipAddress)
	params.Set("origin", origin)
	params.Set("time", strconv.FormatInt(time.Now().Unix(), 10))
	if err := addFieldsVerificationData(params, req.Fields); err != nil {
		return vs.failResponse("INVALID_FIELDS", "Invalid fields"), nil
	}

	// Preserve ordinary custom fields and namespace legacy nested collisions.
	hisScoreStr := ""
	if payload.Challenge.Parameters.Data != nil {
		hisScoreStr, _ = challengeDataString(payload.Challenge.Parameters.Data, hisScoreDataKey)
		for key, value := range payload.Challenge.Parameters.Data {
			if key == challengeIDDataKey || key == hisScoreDataKey {
				continue
			}
			if strVal, ok := value.(string); ok && !params.Has(key) {
				params.Set(key, strVal)
			}
		}
	}
	// Derive score, penalty, and classification from HIS data.
	// hisScore is now a bot probability (higher = more bot-like).
	// When hisScore is absent (auto_difficulty was OFF), default to 0.0 (no suspicion).
	hisScore := 0.0
	if hisScoreStr != "" {
		var parseErr error
		hisScore, parseErr = strconv.ParseFloat(hisScoreStr, 64)
		if parseErr != nil {
			log.DebugPrint("hisScore parse error: %v (raw=%q)", parseErr, hisScoreStr)
			hisScore = 0.0 // fail open on malformed data
		}
	}
	// Penalty is the bot score directly: higher = worse.
	penalty := hisScore

	// Classification using configurable thresholds.
	th := getHISThresholds(setting.Cfg.AutoDifficulty)
	classification := "GOOD"
	if hisScore >= th.Suspect {
		classification = "SUSPICIOUS"
	}
	if hisScore >= th.Bot {
		classification = "BOT"
	}

	params.Set("score", fmt.Sprintf("%.4f", hisScore))
	params.Set("penalty", fmt.Sprintf("%.4f", penalty))
	params.Set("classification", classification)

	verificationDataStr := params.Encode()

	// 6. Compute server signature:
	//    hash = SHA256(verificationData)
	//    signature = HMAC-SHA256(hash, hmacSecret) as hex
	serverSig := computeServerSignature(verificationDataStr, vs.hmacSecret)

	// 7. Build server signature payload and encode as base64 JSON
	serverPayload := altcha.ServerSignaturePayload{
		Algorithm:        altcha.SHA256,
		VerificationData: verificationDataStr,
		Signature:        serverSig,
		Verified:         true,
	}

	serverPayloadJSON, _ := json.Marshal(serverPayload)
	serverPayloadB64 := base64.StdEncoding.EncodeToString(serverPayloadJSON)

	return model.VerifyResponse{
		Algorithm:        "SHA-256",
		APIKey:           "",
		ID:               challengeID,
		Payload:          serverPayloadB64,
		Score:            hisScore,
		Signature:        serverSig,
		VerificationData: verificationDataStr,
		Verified:         true,
	}, nil
}

// VerifySignature verifies a server signature payload (public endpoint).
func (vs *VerifyService) VerifySignature(rawPayload json.RawMessage) (model.VerifySignatureResponse, error) {
	// Determine payload type and pass to altcha lib
	var payloadForVerify interface{}

	trimmed := strings.TrimSpace(string(rawPayload))
	if len(trimmed) > 0 && trimmed[0] == '"' {
		// It's a base64 string
		var str string
		if err := json.Unmarshal(rawPayload, &str); err != nil {
			return model.VerifySignatureResponse{
				Verified: false,
				Reason:   "INVALID_PAYLOAD",
			}, nil
		}
		payloadForVerify = str
	} else {
		// It's a JSON object — unmarshal into the expected struct
		var sp altcha.ServerSignaturePayload
		if err := json.Unmarshal(rawPayload, &sp); err != nil {
			return model.VerifySignatureResponse{
				Verified: false,
				Reason:   "INVALID_PAYLOAD",
			}, nil
		}
		payloadForVerify = sp
	}

	result, err := altcha.VerifyServerSignature(payloadForVerify, vs.hmacSecret)
	if err != nil {
		log.ErrorPrint("VerifyServerSignature error: %v", err)
		return model.VerifySignatureResponse{
			Verified: false,
			Reason:   "VERIFICATION_ERROR",
		}, nil
	}

	if !result.Verified {
		reason := "INVALID_SIGNATURE"
		if result.Expired {
			reason = "PAYLOAD_EXPIRED"
		} else if result.InvalidSolution {
			reason = "INVALID_SOLUTION"
		}

		vd := toVerificationDataDetail(result.VerificationData)

		return model.VerifySignatureResponse{
			APIKey:           nil,
			Verified:         false,
			Reason:           reason,
			VerificationData: vd,
		}, nil
	}

	// Replay check: hash the verificationData + signature
	if result.VerificationData != nil {
		// Reconstruct the signature hash for replay detection
		vd := result.VerificationData
		hashInput := fmt.Sprintf("%s:%d", vd.IpAddress, vd.Expire)
		// Also use the raw payload for uniqueness
		hash := sha256.Sum256(append([]byte(string(rawPayload)), []byte(hashInput)...))
		hashStr := hex.EncodeToString(hash[:])
		ttl := time.Duration(setting.Cfg.Altcha.ExpiresIn) * time.Second
		if err := vs.store.MarkSignatureUsed(hashStr, ttl); err != nil {
			if errors.Is(err, store.ErrAlreadyUsed) {
				detail := toVerificationDataDetail(result.VerificationData)
				return model.VerifySignatureResponse{
					APIKey:           nil,
					Verified:         false,
					Reason:           "PAYLOAD_ALREADY_USED",
					VerificationData: detail,
				}, nil
			}
			return model.VerifySignatureResponse{}, fmt.Errorf("record server signature replay state: %w", err)
		}
	}

	apiKey := ""
	vd := toVerificationDataDetail(result.VerificationData)

	return model.VerifySignatureResponse{
		APIKey:           &apiKey,
		Verified:         true,
		VerificationData: vd,
	}, nil
}

// --- Helper functions ---

func challengeDataString(data map[string]interface{}, key string) (string, bool) {
	if data == nil {
		return "", false
	}
	value, ok := data[key]
	if !ok {
		return "", false
	}
	str, ok := value.(string)
	return str, ok
}

func addFieldsVerificationData(params url.Values, fields map[string]string) error {
	if len(fields) == 0 {
		return nil
	}
	if len(fields) > 50 {
		return fmt.Errorf("too many fields")
	}

	names := make([]string, 0, len(fields))
	for name, value := range fields {
		if name == "" || len(name) > 100 || strings.ContainsAny(name, ",\r\n") {
			return fmt.Errorf("invalid field name")
		}
		if len(value) > 4096 || strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("invalid field value")
		}
		names = append(names, name)
	}
	sort.Strings(names)

	values := make([]string, len(names))
	for i, name := range names {
		values[i] = fields[name]
	}
	hash := sha256.Sum256([]byte(strings.Join(values, "\n")))
	params.Set("fields", strings.Join(names, ","))
	params.Set("fieldsHash", hex.EncodeToString(hash[:]))
	return nil
}

func parsePayload(raw json.RawMessage) (altcha.Payload, error) {
	var p altcha.Payload

	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) > 0 && trimmed[0] == '"' {
		// Base64-encoded string
		var str string
		if err := json.Unmarshal(raw, &str); err != nil {
			return p, err
		}
		decoded, err := base64.StdEncoding.DecodeString(str)
		if err != nil {
			return p, err
		}
		err = json.Unmarshal(decoded, &p)
		return p, err
	}
	// JSON object
	err := json.Unmarshal(raw, &p)
	return p, err
}

// computeServerSignature computes HMAC-SHA256(SHA256(verificationData), hmacSecret)
func computeServerSignature(verificationData string, hmacSecret string) string {
	h := sha256.Sum256([]byte(verificationData))
	mac := hmac.New(sha256.New, []byte(hmacSecret))
	mac.Write(h[:])
	return hex.EncodeToString(mac.Sum(nil))
}

func toVerificationDataDetail(vd *altcha.ServerSignatureVerificationData) *model.VerificationDataDetail {
	if vd == nil {
		return nil
	}
	return &model.VerificationDataDetail{
		Classification: vd.Classification,
		Expire:         float64(vd.Expire),
		IPAddress:      vd.IpAddress,
		Score:          vd.Score,
		Verified:       vd.Verified,
		Fields:         vd.Fields,
		FieldsHash:     vd.FieldsHash,
		Reasons:        vd.Reasons,
		Extra:          vd.Extra,
	}
}

func (vs *VerifyService) failResponse(code, errMsg string) model.VerifyResponse {
	return model.VerifyResponse{
		Algorithm:        "SHA-256",
		APIKey:           "",
		ID:               uuid.New().String(),
		Payload:          "",
		Reason:           errMsg,
		Score:            0,
		Signature:        "",
		VerificationData: "",
		Verified:         false,
	}
}
