package service

import (
	"strings"
	"testing"
	"time"

	"afcap/fs"

	"github.com/golang/freetype"
	"golang.org/x/image/font/gofont/goregular"
)

// initFontForTest parses a real TrueType font so that the captcha drawing
// code (which requires a non-nil fs.CaptchaFont) does not panic.
func initFontForTest() {
	font, err := freetype.ParseFont(goregular.TTF)
	if err != nil {
		panic("failed to parse goregular font for tests: " + err.Error())
	}
	fs.CaptchaFont = font
}

// ---------------------------------------------------------------------------
// CaptchaService.Generate
// ---------------------------------------------------------------------------

func TestCaptchaService_Generate(t *testing.T) {
	initFontForTest()

	ps := newTestPayloadStore(t)
	cs := NewCaptchaService(ps)

	salt := "test-captcha-salt"
	ttl := 5 * time.Minute

	b64, length, err := cs.Generate(salt, ttl)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	// 1. The returned string must be a base64-encoded JPEG data-URI.
	if !strings.HasPrefix(b64, "data:image/jpeg;base64,") {
		t.Errorf("base64Image should start with 'data:image/jpeg;base64,', got prefix: %s",
			truncForLog(b64, 40))
	}

	// 2. The encoded string must have meaningful length.
	if len(b64) == 0 {
		t.Error("base64Image should not be empty")
	}

	// 3. The answer length (character count) must be > 0.
	if length <= 0 {
		t.Errorf("answer length = %d, want > 0", length)
	}

	// 4. Captcha requirements and the answer are stored together by signed ID.
	state, err := ps.GetChallengeState(salt)
	if err != nil {
		t.Fatalf("GetChallengeState: %v", err)
	}
	if !state.CaptchaRequired {
		t.Error("Stored challenge should require captcha")
	}
	if state.CaptchaAnswer == "" {
		t.Error("Stored captcha answer should not be empty")
	}
	if len(state.CaptchaAnswer) != length {
		t.Errorf("Stored answer length = %d, reported length = %d; should match",
			len(state.CaptchaAnswer), length)
	}
}

// truncForLog truncates a string for readable test output.
func truncForLog(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
