package controller

import (
	"afcap/lib/tool"
	"afcap/setting"
	"encoding/json"
	"errors"
	"io"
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

func NewChallengeController(captchaSvc *service.CaptchaService, ps *store.PayloadStore, sentinel *service.Sentinel) *ChallengeController {
	return &ChallengeController{
		svc: service.NewChallengeService(captchaSvc, ps, sentinel),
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
// It accepts an optional HIS payload in the body for behavioural scoring.
// Custom parameters are passed as URL query params prefixed with "params."
func (cc *ChallengeController) HandlePOST(c *gin.Context) {
	var hisReq model.ChallengePOSTRequest
	if err := c.ShouldBindJSON(&hisReq); err != nil && !errors.Is(err, io.EOF) {
		model.ErrorJSON(c, http.StatusBadRequest, "Invalid request body", "BAD_REQUEST")
		return
	}
	if !validHISPayload(hisReq.HIS) {
		model.ErrorJSON(c, http.StatusBadRequest, "HIS payload is too large", "HIS_TOO_LARGE")
		return
	}

	customParams := parseCustomParams(c)
	ipAddress := c.ClientIP()

	resp, err := cc.svc.GenerateChallenge(customParams, ipAddress, c.Request, hisReq.HIS)
	if err != nil {
		log.ErrorPrint("GenerateChallenge error: %v", err)
		model.ErrorJSON(c, http.StatusInternalServerError, "Failed to generate challenge", "CHALLENGE_ERROR")
		return
	}

	setAltchaConfigHeader(c)
	c.JSON(http.StatusOK, resp)
}

func validHISPayload(his *model.HISPayload) bool {
	return service.ValidHISPayload(his)
}

// parseCustomParams extracts params.* query parameters from the request.
func parseCustomParams(c *gin.Context) map[string]string {
	customParams := make(map[string]string)
	paramCount := 0
	for key, values := range c.Request.URL.Query() {
		if strings.HasPrefix(key, "params.") {
			paramName := strings.TrimPrefix(key, "params.")
			if !validCustomParamName(paramName) || isReservedCustomParam(paramName) {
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

func validCustomParamName(name string) bool {
	if name == "" || len(name) > 20 {
		return false
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

func isReservedCustomParam(name string) bool {
	_, reserved := reservedCustomParams[strings.ToLower(name)]
	return reserved
}

var reservedCustomParams = map[string]struct{}{
	"challengealgorithm": {}, "challengeid": {}, "origin": {}, "score": {},
}
