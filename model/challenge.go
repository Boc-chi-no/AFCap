package model

import "encoding/json"

// --- Challenge Response ---

type HISResponse struct {
	HIS HISInfo `json:"his"`
}

type HISInfo struct {
	URL string `json:"url"`
}

type CodeChallengeResult struct {
	Audio  string `json:"audio"`
	Image  string `json:"image"`
	Length int    `json:"length"`
}

// ChallengeResponseV2 is the unified response for both GET and POST /v1/challenge.
// GET:  returns the full struct with HIS info (parameters/signature are null).
// POST: returns the full struct with PoW challenge data (his is null).
type ChallengeResponseV2 struct {
	Parameters    interface{}          `json:"parameters"`
	Signature     string               `json:"signature"`
	CodeChallenge *CodeChallengeResult `json:"codeChallenge,omitempty"`
	HIS           *HISInfo             `json:"his,omitempty"`
}

// --- Challenge Request ---

type HISPayload struct {
	Focus          [][]float64 `json:"focus"`
	MaxTouchPoints int         `json:"maxTouchPoints"`
	Pointer        [][]float64 `json:"pointer"`
	Scroll         [][]float64 `json:"scroll"`
	Touch          [][]float64 `json:"touch"`
	Time           int         `json:"time"`
}

type ChallengePOSTRequest struct {
	HIS *HISPayload `json:"his"`
}

// --- Verify Request / Response ---

// VerifyRequest accepts payload as either a base64 string or a JSON object.
type VerifyRequest struct {
	Code     string            `json:"code"`
	Fields   map[string]string `json:"fields"`
	Payload  json.RawMessage   `json:"payload"`
	TimeZone string            `json:"timeZone"`
}

type VerifyResponse struct {
	Algorithm        string  `json:"algorithm"`
	APIKey           string  `json:"apiKey"`
	ID               string  `json:"id"`
	Payload          string  `json:"payload"`
	Reason           string  `json:"reason,omitempty"`
	Score            float64 `json:"score"`
	Signature        string  `json:"signature"`
	VerificationData string  `json:"verificationData"`
	Verified         bool    `json:"verified"`
}

// --- Verify Signature Request / Response ---

type VerifySignatureRequest struct {
	Payload json.RawMessage `json:"payload"`
}

type VerificationDataDetail struct {
	Classification     string            `json:"classification"`
	Device             *DeviceInfo       `json:"device,omitempty"`
	Expire             float64           `json:"expire"`
	ID                 string            `json:"id"`
	IPAddress          string            `json:"ipAddress"`
	Penalty            float64           `json:"penalty"`
	Reasons            []string          `json:"reasons"`
	Score              float64           `json:"score"`
	Verified           bool              `json:"verified"`
	Origin             string            `json:"origin,omitempty"`
	Fields             []string          `json:"fields,omitempty"`
	FieldsHash         string            `json:"fieldsHash,omitempty"`
	ChallengeAlgorithm string            `json:"challengeAlgorithm,omitempty"`
	Extra              map[string]string `json:"extra,omitempty"`
}

type DeviceInfo struct {
	Browser string `json:"browser"`
	EDK     string `json:"edk"`
	Type    string `json:"type"`
}

type VerifySignatureResponse struct {
	APIKey           *string                 `json:"apiKey"`
	Reason           string                  `json:"reason,omitempty"`
	VerificationData *VerificationDataDetail `json:"verificationData"`
	Verified         bool                    `json:"verified"`
}
