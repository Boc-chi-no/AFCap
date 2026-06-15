package model

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.TestMode)
}

// ---------- SuccessJSON ----------

func TestSuccessJSON(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	payload := map[string]interface{}{
		"message": "ok",
		"data":    42,
	}
	SuccessJSON(c, payload)

	if w.Code != http.StatusOK {
		t.Errorf("status code = %d, want %d", w.Code, http.StatusOK)
	}

	ct := w.Header().Get("Content-Type")
	if ct != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json; charset=utf-8")
	}

	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to unmarshal response body: %v", err)
	}

	if body["message"] != "ok" {
		t.Errorf("body.message = %v, want %q", body["message"], "ok")
	}

	// JSON numbers are float64 by default
	if body["data"] != float64(42) {
		t.Errorf("body.data = %v, want %v", body["data"], 42)
	}
}

func TestSuccessJSONWithSlice(t *testing.T) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	payload := []string{"a", "b", "c"}
	SuccessJSON(c, payload)

	if w.Code != http.StatusOK {
		t.Errorf("status code = %d, want %d", w.Code, http.StatusOK)
	}

	var body []string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to unmarshal response body: %v", err)
	}

	if len(body) != 3 {
		t.Errorf("body length = %d, want 3", len(body))
	}
}

// ---------- ErrorJSON ----------

func TestErrorJSON(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		errMsg     string
		code       string
	}{
		{"bad request", http.StatusBadRequest, "invalid input", "INVALID_INPUT"},
		{"not found", http.StatusNotFound, "resource not found", "NOT_FOUND"},
		{"internal server error", http.StatusInternalServerError, "something went wrong", "INTERNAL_ERROR"},
		{"empty code", http.StatusBadRequest, "bad request", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)

			ErrorJSON(c, tt.statusCode, tt.errMsg, tt.code)

			if w.Code != tt.statusCode {
				t.Errorf("status code = %d, want %d", w.Code, tt.statusCode)
			}

			var body ErrorResponse
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("failed to unmarshal response body: %v", err)
			}

			if body.Error != tt.errMsg {
				t.Errorf("error = %q, want %q", body.Error, tt.errMsg)
			}

			if body.StatusCode != tt.statusCode {
				t.Errorf("statusCode = %d, want %d", body.StatusCode, tt.statusCode)
			}

			if body.Code != tt.code {
				t.Errorf("code = %q, want %q", body.Code, tt.code)
			}
		})
	}
}

// ---------- ErrorResponse struct JSON marshaling ----------

func TestErrorResponseJSONMarshaling(t *testing.T) {
	t.Run("marshal with all fields", func(t *testing.T) {
		er := ErrorResponse{
			Error:      "test error",
			StatusCode: 400,
			Code:       "ERR_001",
		}

		data, err := json.Marshal(er)
		if err != nil {
			t.Fatalf("json.Marshal returned error: %v", err)
		}

		var result map[string]interface{}
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatalf("json.Unmarshal returned error: %v", err)
		}

		if result["error"] != "test error" {
			t.Errorf("error field = %v, want %q", result["error"], "test error")
		}
		if result["statusCode"] != float64(400) {
			t.Errorf("statusCode field = %v, want %d", result["statusCode"], 400)
		}
		if result["code"] != "ERR_001" {
			t.Errorf("code field = %v, want %q", result["code"], "ERR_001")
		}
	})

	t.Run("marshal with empty code is omitted via omitempty", func(t *testing.T) {
		er := ErrorResponse{
			Error:      "test error",
			StatusCode: 500,
			Code:       "",
		}

		data, err := json.Marshal(er)
		if err != nil {
			t.Fatalf("json.Marshal returned error: %v", err)
		}

		var result map[string]interface{}
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatalf("json.Unmarshal returned error: %v", err)
		}

		// Code has `omitempty` tag, so it should be absent when empty
		if _, exists := result["code"]; exists {
			t.Errorf("code field should be omitted when empty, but got: %v", result["code"])
		}
	})

	t.Run("roundtrip marshal and unmarshal", func(t *testing.T) {
		original := ErrorResponse{
			Error:      "roundtrip error",
			StatusCode: 422,
			Code:       "RT_ERR",
		}

		data, err := json.Marshal(original)
		if err != nil {
			t.Fatalf("json.Marshal returned error: %v", err)
		}

		var decoded ErrorResponse
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("json.Unmarshal returned error: %v", err)
		}

		if decoded.Error != original.Error {
			t.Errorf("Error = %q, want %q", decoded.Error, original.Error)
		}
		if decoded.StatusCode != original.StatusCode {
			t.Errorf("StatusCode = %d, want %d", decoded.StatusCode, original.StatusCode)
		}
		if decoded.Code != original.Code {
			t.Errorf("Code = %q, want %q", decoded.Code, original.Code)
		}
	})
}

// ---------- VerifyRequest struct JSON unmarshaling ----------

func TestVerifyRequestJSONUnmarshaling(t *testing.T) {
	t.Run("payload as base64 string", func(t *testing.T) {
		jsonData := `{
			"code": "abc123",
			"fields": {"key1": "val1"},
			"payload": "SGVsbG8gV29ybGQ=",
			"timeZone": "UTC"
		}`

		var req VerifyRequest
		if err := json.Unmarshal([]byte(jsonData), &req); err != nil {
			t.Fatalf("json.Unmarshal returned error: %v", err)
		}

		if req.Code != "abc123" {
			t.Errorf("Code = %q, want %q", req.Code, "abc123")
		}
		if req.Fields["key1"] != "val1" {
			t.Errorf("Fields[key1] = %q, want %q", req.Fields["key1"], "val1")
		}
		if req.TimeZone != "UTC" {
			t.Errorf("TimeZone = %q, want %q", req.TimeZone, "UTC")
		}

		// Payload is json.RawMessage - should contain the raw JSON value
		var payloadStr string
		if err := json.Unmarshal(req.Payload, &payloadStr); err != nil {
			t.Fatalf("failed to unmarshal payload as string: %v", err)
		}
		if payloadStr != "SGVsbG8gV29ybGQ=" {
			t.Errorf("payload string = %q, want %q", payloadStr, "SGVsbG8gV29ybGQ=")
		}
	})

	t.Run("payload as JSON object", func(t *testing.T) {
		jsonData := `{
			"code": "xyz789",
			"fields": {"key2": "val2", "key3": "val3"},
			"payload": {"algorithm": "SHA-256", "challenge": "abc"},
			"timeZone": "Asia/Tokyo"
		}`

		var req VerifyRequest
		if err := json.Unmarshal([]byte(jsonData), &req); err != nil {
			t.Fatalf("json.Unmarshal returned error: %v", err)
		}

		if req.Code != "xyz789" {
			t.Errorf("Code = %q, want %q", req.Code, "xyz789")
		}
		if len(req.Fields) != 2 {
			t.Errorf("Fields length = %d, want 2", len(req.Fields))
		}
		if req.Fields["key2"] != "val2" {
			t.Errorf("Fields[key2] = %q, want %q", req.Fields["key2"], "val2")
		}
		if req.TimeZone != "Asia/Tokyo" {
			t.Errorf("TimeZone = %q, want %q", req.TimeZone, "Asia/Tokyo")
		}

		// Payload should be a valid JSON object
		var payloadObj map[string]string
		if err := json.Unmarshal(req.Payload, &payloadObj); err != nil {
			t.Fatalf("failed to unmarshal payload as object: %v", err)
		}
		if payloadObj["algorithm"] != "SHA-256" {
			t.Errorf("payload.algorithm = %q, want %q", payloadObj["algorithm"], "SHA-256")
		}
		if payloadObj["challenge"] != "abc" {
			t.Errorf("payload.challenge = %q, want %q", payloadObj["challenge"], "abc")
		}
	})

	t.Run("empty payload", func(t *testing.T) {
		jsonData := `{
			"code": "test",
			"fields": {},
			"timeZone": "UTC"
		}`

		var req VerifyRequest
		if err := json.Unmarshal([]byte(jsonData), &req); err != nil {
			t.Fatalf("json.Unmarshal returned error: %v", err)
		}

		if req.Code != "test" {
			t.Errorf("Code = %q, want %q", req.Code, "test")
		}
		// Payload should be nil when not provided
		if req.Payload != nil {
			t.Errorf("Payload = %v, want nil", req.Payload)
		}
	})
}
