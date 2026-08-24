package controller

import (
	"net/http"

	"afcap/log"
	"afcap/model"
	"afcap/service"
	"afcap/store"

	"github.com/gin-gonic/gin"
)

type VerifyController struct {
	svc      *service.VerifyService
	sentinel *service.Sentinel
}

func NewVerifyController(ps *store.PayloadStore, sentinel *service.Sentinel) *VerifyController {
	return &VerifyController{
		svc:      service.NewVerifyService(ps),
		sentinel: sentinel,
	}
}

// penalizableReasons lists the verify failure reasons that indicate
// suspicious client behaviour and should trigger a Sentinel penalty.
var penalizableReasons = map[string]bool{
	"INVALID_SOLUTION":     true,
	"INVALID_PAYLOAD":      true,
	"CAPTCHA_INCORRECT":    true,
	"PAYLOAD_ALREADY_USED": true,
}

// HandleVerify processes the client's ALTCHA payload submission.
// POST /v1/verify
func (vc *VerifyController) HandleVerify(c *gin.Context) {
	var req model.VerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		model.ErrorJSON(c, http.StatusBadRequest, "Invalid request body", "BAD_REQUEST")
		return
	}

	if len(req.Payload) == 0 {
		model.ErrorJSON(c, http.StatusBadRequest, "payload is required", "MISSING_PAYLOAD")
		return
	}

	ipAddress := c.ClientIP()
	origin := c.Request.Header.Get("Origin")
	if origin == "" {
		origin = c.Request.Header.Get("Referer")
	}

	resp, err := vc.svc.Verify(req, ipAddress, origin)
	if err != nil {
		log.ErrorPrint("Verify error: %v", err)
		model.ErrorJSON(c, http.StatusInternalServerError, "Verification error", "VERIFY_ERROR")
		return
	}

	// Record a penalty if the verification failed for a suspicious reason.
	if !resp.Verified && vc.sentinel != nil {
		if penalizableReasons[resp.Reason] {
			vc.sentinel.RecordPenalty(ipAddress, "verify_failed:"+resp.Reason)
		}
	}

	c.JSON(http.StatusOK, resp)
}
