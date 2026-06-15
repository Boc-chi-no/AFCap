package controller

import (
	"afcap/lib/tool"
	"afcap/setting"
	"encoding/json"
	"net/http"
	"strings"

	"afcap/log"
	"afcap/model"
	"afcap/service"
	"afcap/store"

	"github.com/gin-gonic/gin"
)

type ChallengeController struct {
	svc *service.ChallengeService
}

func NewChallengeController(captchaSvc *service.CaptchaService, ps *store.PayloadStore) *ChallengeController {
	return &ChallengeController{
		svc: service.NewChallengeService(captchaSvc, ps),
	}
}

// setAltchaConfigHeader sets the x-altcha-config response header.
// The ALTCHA widget reads this header from the challenge response to configure
// internal state (verifyUrl, etc.) before processing the response body.
func setAltchaConfigHeader(c *gin.Context) {
	baseHost := setting.Cfg.HTTP.BaseHost
	if strings.TrimSpace(baseHost) == "" {
		baseHost = ""
	} else {
		baseHost = tool.ConcatStrings("https://", baseHost)
	}
	cfg := map[string]interface{}{
		"verifyurl": tool.ConcatStrings(baseHost, setting.Cfg.HTTP.BasePath, "/v1/verify"),
	}
	if b, err := json.Marshal(cfg); err == nil {
		c.Header("x-altcha-config", string(b))
	}
}

// HandleGET returns the HIS redirect URL (does NOT generate a challenge).
// The ALTCHA widget fetches this via GET and then POSTs HIS data to the returned URL.
func (cc *ChallengeController) HandleGET(c *gin.Context) {
	setAltchaConfigHeader(c)
	resp := cc.svc.GenerateHISResponse()
	c.JSON(http.StatusOK, resp)
}

// HandlePOST generates a PoW v2 challenge.
// It accepts an optional HIS payload in the body (currently received but not analyzed).
// Custom parameters are passed as URL query params prefixed with "params."
func (cc *ChallengeController) HandlePOST(c *gin.Context) {
	// Accept HIS payload (received but not processed yet)
	var hisReq model.ChallengePOSTRequest
	_ = c.ShouldBindJSON(&hisReq) // ignore bind errors — HIS is optional

	customParams := parseCustomParams(c)
	ipAddress := c.ClientIP()

	resp, err := cc.svc.GenerateChallenge(customParams, ipAddress)
	if err != nil {
		log.ErrorPrint("GenerateChallenge error: %v", err)
		model.ErrorJSON(c, http.StatusInternalServerError, "Failed to generate challenge", "CHALLENGE_ERROR")
		return
	}

	setAltchaConfigHeader(c)
	c.JSON(http.StatusOK, resp)
}

// parseCustomParams extracts params.* query parameters from the request.
func parseCustomParams(c *gin.Context) map[string]string {
	customParams := make(map[string]string)
	paramCount := 0
	for key, values := range c.Request.URL.Query() {
		if strings.HasPrefix(key, "params.") {
			paramName := strings.TrimPrefix(key, "params.")
			if paramName == "" || len(paramName) > 20 {
				continue
			}
			if len(values) == 0 || len(values[0]) > 100 {
				continue
			}
			if paramCount >= 10 {
				break
			}
			customParams[paramName] = values[0]
			paramCount++
		}
	}
	return customParams
}
