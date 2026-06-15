package controller

import (
	"afcap/lib/tool"
	"afcap/setting"
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"afcap/fs"
	"afcap/lib/lfs"
	"afcap/log"
	"afcap/service"
	"afcap/store"

	"github.com/gin-contrib/pprof"
	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

var (
	router     *gin.Engine
	svcCaptcha *service.CaptchaService
	svcPayload *store.PayloadStore
)

// InitController creates the Gin engine and applies middleware.
// Matches AFCAP controller.InitController() pattern.
func InitController(cs *service.CaptchaService, ps *store.PayloadStore) {
	if setting.Cfg.RunMode == "dev" {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.DefaultWriter = log.NullOut
		gin.DefaultErrorWriter = log.NullOut
		gin.SetMode(gin.ReleaseMode)
	}

	router = gin.New()

	if setting.Cfg.HTTP.LooseCORS {
		router.Use(LooseCORS())
	}

	gin.DebugPrintRouteFunc = func(httpMethod, absolutePath, handlerName string, nuHandlers int) {
		log.DebugPrint("%v %v %v %v\n", httpMethod, absolutePath, handlerName, nuHandlers)
	}

	router.Use(ReqLogger())

	if setting.Cfg.HTTPLimiter.EnableLimiter {
		router.Use(
			NewLimiter(rate.Limit(setting.Cfg.HTTPLimiter.LimitRate),
				setting.Cfg.HTTPLimiter.LimitBurst,
				time.Duration(setting.Cfg.HTTPLimiter.Timeout)*time.Millisecond),
		)
	}

	// Store services for use in InitRouter
	svcCaptcha = cs
	svcPayload = ps
}

// InitRouter registers API routes and sets up static file serving.
// Matches AFCAP controller.InitRouter() pattern.
func InitRouter() {
	BasePath := strings.TrimPrefix(strings.TrimSuffix(strings.Join(strings.Fields(setting.Cfg.HTTP.BasePath), ""), "/"), "/")
	if BasePath != "" {
		BasePath = tool.ConcatStrings("/", BasePath)
	}

	setting.Cfg.HTTP.BasePath = BasePath

	// Initialize controllers
	challengeCtrl := NewChallengeController(svcCaptcha, svcPayload)
	verifyCtrl := NewVerifyController(svcPayload)
	verifySigCtrl := NewVerifySignatureController(svcPayload)

	// Service Test Interface
	router.GET(BasePath+"/ping", Ping)

	// API routes
	router.GET(BasePath+"/v1/challenge", challengeCtrl.HandleGET)
	router.POST(BasePath+"/v1/challenge", challengeCtrl.HandlePOST)
	router.POST(BasePath+"/v1/verify", verifyCtrl.HandleVerify)
	router.POST(BasePath+"/v1/verify/signature", verifySigCtrl.HandleVerifySignature)

	if setting.Cfg.HTTP.DisableFilesDirEmbed { //Static files
		if strings.Join(strings.Fields(setting.Cfg.HTTP.FilesDirURI), "") != "" {
			router.NoRoute(gin.WrapH(http.StripPrefix(BasePath, http.FileServer(
				lfs.LlsFileSystem{
					Fs: http.Dir(setting.Cfg.HTTP.FilesDirURI), //Use of external resources
				},
			))))
		} else {
			log.PanicPrint("STATIC_FILES_DIR_URI not allowed to be empty")
		}
	} else {
		router.NoRoute(gin.WrapH(http.StripPrefix(BasePath,
			tool.HTTPAddPrefix("/ui", http.FileServer(
				lfs.LlsFileSystem{
					Fs: fs.StatikFS, //Use of embedded resources
				},
			)),
		)))
	}

	if setting.Cfg.RunMode == "dev" {
		pprof.Register(router) //debug
	}
}

// RunServer starts the HTTP server.
// Matches AFCAP controller.RunServer() pattern.
func RunServer() {
	log.InfoPrint("Listening and serving HTTP on %s", setting.Cfg.HTTP.Listen)
	err := router.Run(setting.Cfg.HTTP.Listen)
	if err != nil {
		log.PanicPrint("Start Web Server Fail: %s", err)
	}
}

// ─── Middleware ────────────────────────────────────────────────────────────────

func ReqLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		startTime := time.Now()

		c.Next()

		endTime := time.Now()

		latencyTime := endTime.Sub(startTime)

		reqMethod := c.Request.Method

		reqUri := c.Request.RequestURI

		statusCode := c.Writer.Status()

		clientIP := c.ClientIP()

		log.InfoPrint("| %3d | %13v | %15s | %s | %s |",
			statusCode,
			latencyTime,
			clientIP,
			reqMethod,
			reqUri,
		)
	}
}

func NewLimiter(reqRate rate.Limit, reqBurst int, reqTimeout time.Duration) gin.HandlerFunc {
	limiters := &sync.Map{}

	return func(c *gin.Context) {
		if c.FullPath() != "" {
			key := c.ClientIP()
			limit, _ := limiters.LoadOrStore(key, rate.NewLimiter(reqRate, reqBurst))

			ctx, cancel := context.WithTimeout(c, reqTimeout)
			defer cancel()

			if err := limit.(*rate.Limiter).Wait(ctx); err != nil {
				c.JSON(http.StatusTooManyRequests, gin.H{
					"error":      "Too many requests",
					"statusCode": 429,
				})
				c.Abort()
				return
			}
		}
		c.Next()
	}
}

func LooseCORS() gin.HandlerFunc {
	return func(c *gin.Context) {
		method := c.Request.Method
		origin := c.Request.Header.Get("Origin")
		if origin != "" {
			c.Header("Access-Control-Allow-Origin", "*")
			c.Header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
			c.Header("Access-Control-Allow-Headers", "Origin, X-Requested-With, Content-Type, Accept, Authorization")
			c.Header("Access-Control-Expose-Headers", "Content-Length, Access-Control-Allow-Origin, Access-Control-Allow-Headers, Cache-Control, Content-Language, Content-Type")
			c.Header("Access-Control-Allow-Credentials", "true")
		}
		if method == "OPTIONS" {
			c.AbortWithStatus(http.StatusNoContent)
		}
		c.Next()
	}
}
