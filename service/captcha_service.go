package service

import (
	"bytes"
	"encoding/base64"
	"image/jpeg"
	"time"

	"afcap/fs"
	"afcap/lib/captcha"
	"afcap/log"
	"afcap/store"

	"github.com/llgcode/draw2d"
)

type CaptchaService struct {
	fontCache draw2d.FontCache
	store     *store.PayloadStore
}

func NewCaptchaService(ps *store.PayloadStore) *CaptchaService {
	fc := draw2d.NewSyncFolderFontCache(".")
	return &CaptchaService{
		fontCache: fc,
		store:     ps,
	}
}

// Generate produces a captcha image, stores the challenge state in BadgerDB,
// and returns the base64 JPEG string + answer length.
func (cs *CaptchaService) Generate(challengeID string, ttl time.Duration) (base64Image string, length int, err error) {
	cp := captcha.NewCaptcha(180, 50, 4)
	cp.SetMode(1) // math mode
	cp.SetFontCache(cs.fontCache)
	if fs.CaptchaFont != nil {
		cp.SetFont(fs.CaptchaFont)
	}

	code, img := cp.OutPut()

	// Encode as JPEG
	var buf bytes.Buffer
	if err = jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		return "", 0, err
	}

	b64 := "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())

	// Store whether this signed challenge requires a captcha and its answer.
	if err = cs.store.SaveChallengeState(challengeID, store.ChallengeState{
		CaptchaRequired: true,
		CaptchaAnswer:   code,
	}, ttl); err != nil {
		log.ErrorPrint("Failed to save challenge state: %v", err)
		return "", 0, err
	}

	log.DebugPrint("Captcha generated: challengeID=%s, len=%d", challengeID, len(code))
	return b64, len(code), nil
}
