package controller

import (
	"afcap/lib/tool"
	"afcap/setting"
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"afcap/fs"
	"afcap/lib/lfs"
	"afcap/log"
	"afcap/model"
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
	sentinel   *service.Sentinel
)

const (
	maxRequestBodyBytes = 256 << 10
	maxRawQueryBytes    = 8 << 10
	maxQueryParams      = 32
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

	// Initialize Sentinel for multi-signal risk assessment.
	sentinel = service.NewSentinel(ps, setting.Cfg.AutoDifficulty)
	// Start the background RPS bucket reset loop (resets every 60 seconds).
	sentinel.StartRPSResetLoop(60 * time.Second)

	router = gin.New()
	trustedProxies, err := parseTrustedProxies(setting.Cfg.HTTP.TrustedProxies)
	if err != nil {
		panic(fmt.Sprintf("invalid TRUSTED_PROXIES: %v", err))
	}
	if err := router.SetTrustedProxies(trustedProxies); err != nil {
		panic(fmt.Sprintf("configure TRUSTED_PROXIES: %v", err))
	}
	router.Use(RequestLimits())

	if setting.Cfg.HTTP.LooseCORS {
		router.Use(LooseCORS())
	}

	gin.DebugPrintRouteFunc = func(httpMethod, absolutePath, handlerName string, nuHandlers int) {
		log.DebugPrint("%v %v %v %v\n", httpMethod, absolutePath, handlerName, nuHandlers)
	}

	router.Use(ReqLogger())

	// Server load tracking middleware — must come before the rate limiter
	// so that every request (including rate-limited ones) is counted.
	router.Use(ServerLoadMiddleware(sentinel))

	if setting.Cfg.HTTPLimiter.EnableLimiter {
		router.Use(
			NewLimiter(rate.Limit(setting.Cfg.HTTPLimiter.LimitRate),
				setting.Cfg.HTTPLimiter.LimitBurst,
				time.Duration(setting.Cfg.HTTPLimiter.Timeout)*time.Millisecond,
				sentinel),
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
	challengeCtrl := NewChallengeController(svcCaptcha, svcPayload, sentinel)
	verifyCtrl := NewVerifyController(svcPayload, sentinel)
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
	server := &http.Server{
		Addr:              setting.Cfg.HTTP.Listen,
		Handler:           router,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	err := server.ListenAndServe()
	if err != nil {
		log.PanicPrint("Start Web Server Fail: %s", err)
	}
}

func parseTrustedProxies(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}

	parts := strings.Split(raw, ",")
	proxies := make([]string, 0, len(parts))
	for _, part := range parts {
		proxy := strings.TrimSpace(part)
		if proxy == "" {
			continue
		}
		if net.ParseIP(proxy) == nil {
			if _, _, err := net.ParseCIDR(proxy); err != nil {
				return nil, fmt.Errorf("%q is not an IP or CIDR", proxy)
			}
		}
		proxies = append(proxies, proxy)
	}
	return proxies, nil
}

// ─── Middleware ────────────────────────────────────────────────────────────────

func RequestLimits() gin.HandlerFunc {
	return func(c *gin.Context) {
		rawQuery := c.Request.URL.RawQuery
		if len(rawQuery) > maxRawQueryBytes ||
			(rawQuery != "" && strings.Count(rawQuery, "&")+1 > maxQueryParams) {
			model.ErrorJSON(c, http.StatusRequestURITooLong, "Query string is too large", "QUERY_TOO_LARGE")
			c.Abort()
			return
		}
		if c.Request.ContentLength > maxRequestBodyBytes {
			model.ErrorJSON(c, http.StatusRequestEntityTooLarge, "Request body is too large", "BODY_TOO_LARGE")
			c.Abort()
			return
		}
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBodyBytes)
		}
		c.Next()
	}
}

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

func NewLimiter(reqRate rate.Limit, reqBurst int, reqTimeout time.Duration, s *service.Sentinel) gin.HandlerFunc {
	limiters := &sync.Map{}

	return func(c *gin.Context) {
		if c.FullPath() != "" {
			key := c.ClientIP()
			limit, _ := limiters.LoadOrStore(key, rate.NewLimiter(reqRate, reqBurst))

			ctx, cancel := context.WithTimeout(c, reqTimeout)
			defer cancel()

			if err := limit.(*rate.Limiter).Wait(ctx); err != nil {
				// Record a penalty for rate-limit violations.
				if s != nil {
					s.RecordPenalty(c.ClientIP(), "rate_limited")
				}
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

// ServerLoadMiddleware tracks active connections and request counts
// for the Sentinel's server-load adaptive difficulty.
func ServerLoadMiddleware(s *service.Sentinel) gin.HandlerFunc {
	return func(c *gin.Context) {
		if s == nil {
			c.Next()
			return
		}
		s.TrackRequestStart()
		defer s.TrackRequestEnd()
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
