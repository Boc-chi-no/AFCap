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

	// 3. Verify code challenge answer (if client submitted a code)
	if req.Code != "" {
		salt := payload.Challenge.Parameters.Salt
		expected, err := vs.store.GetCaptchaAnswer(salt)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return vs.failResponse("CAPTCHA_EXPIRED", "Captcha answer expired or not found"), nil
			}
			return vs.failResponse("INTERNAL_ERROR", "Internal error"), nil
		}
		if strings.TrimSpace(req.Code) != strings.TrimSpace(expected) {
			return vs.failResponse("CAPTCHA_INCORRECT", "Incorrect captcha answer"), nil
		}
	}

	// 4. Replay protection
	payloadID := fmt.Sprintf("%s:%d", payload.Challenge.Signature, payload.Solution.Counter)
	ttl := time.Duration(setting.Cfg.Altcha.ExpiresIn) * time.Second
	if err := vs.store.MarkPayloadUsed(payloadID, payload.Solution.DerivedKey, ttl); err != nil {
		if errors.Is(err, store.ErrAlreadyUsed) {
			return vs.failResponse("PAYLOAD_ALREADY_USED", "This payload has already been verified"), nil
		}
		return vs.failResponse("INTERNAL_ERROR", "Internal error"), nil
	}

	// 5. Build verificationData (URL-encoded)
	verified := true
	verifyID := uuid.New().String()
	expireAt := time.Now().Add(ttl).Unix()

	params := url.Values{}
	params.Set("verified", strconv.FormatBool(verified))
	params.Set("challengeAlgorithm", algorithm)
	params.Set("expire", strconv.FormatInt(expireAt, 10))
	params.Set("id", verifyID)
	params.Set("ipAddress", ipAddress)
	params.Set("origin", origin)
	params.Set("score", "0")
	params.Set("penalty", "0")
	params.Set("classification", "GOOD")
	params.Set("time", strconv.FormatInt(time.Now().Unix(), 10))

	// Include custom data params from the challenge
	if payload.Challenge.Parameters.Data != nil {
		for k, v := range payload.Challenge.Parameters.Data {
			if strVal, ok := v.(string); ok {
				params.Set(k, strVal)
			}
		}
	}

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
		ID:               verifyID,
		Payload:          serverPayloadB64,
		Score:            0,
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
