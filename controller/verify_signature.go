package controller

import (
	"net/http"

	"afcap/log"
	"afcap/model"
	"afcap/service"
	"afcap/store"

	"github.com/gin-gonic/gin"
)

type VerifySignatureController struct {
	svc *service.VerifyService
}

func NewVerifySignatureController(ps *store.PayloadStore) *VerifySignatureController {
	return &VerifySignatureController{
		svc: service.NewVerifyService(ps),
	}
}

// HandleVerifySignature verifies a server signature payload.
// POST /v1/verify/signature — this is a public endpoint.
func (vsc *VerifySignatureController) HandleVerifySignature(c *gin.Context) {
	var req model.VerifySignatureRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		model.ErrorJSON(c, http.StatusBadRequest, "Invalid request body", "BAD_REQUEST")
		return
	}

	if len(req.Payload) == 0 || string(req.Payload) == "null" {
		model.ErrorJSON(c, http.StatusBadRequest, "payload is required", "MISSING_PAYLOAD")
		return
	}

	resp, err := vsc.svc.VerifySignature(req.Payload)
	if err != nil {
		log.ErrorPrint("VerifySignature error: %v", err)
		model.ErrorJSON(c, http.StatusInternalServerError, "Verification error", "VERIFY_ERROR")
		return
	}

	c.JSON(http.StatusOK, resp)
}
