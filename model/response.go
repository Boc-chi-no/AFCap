package model

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

type ErrorResponse struct {
	Error      string `json:"error"`
	StatusCode int    `json:"statusCode"`
	Code       string `json:"code,omitempty"`
}

func SuccessJSON(c *gin.Context, data interface{}) {
	c.JSON(http.StatusOK, data)
}

func ErrorJSON(c *gin.Context, statusCode int, errMsg string, code string) {
	c.JSON(statusCode, ErrorResponse{
		Error:      errMsg,
		StatusCode: statusCode,
		Code:       code,
	})
}
