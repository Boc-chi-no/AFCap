package model

import "os"

type Config struct {
	RunMode string `ini:"RUN_MODE"`

	Altcha         AltchaConfig         `ini:"altcha"`
	LOG            LOGConfig            `ini:"log"`
	HTTP           HTTPConfig           `ini:"http"`
	HTTPLimiter    HTTPLimiterConfig    `ini:"http_limiter"`
	BadgerDB       BadgerDBConfig       `ini:"badgerdb"`
	AutoDifficulty AutoDifficultyConfig `ini:"auto_difficulty"`
}

type AltchaConfig struct {
	HMACSecret    string `ini:"HMAC_SECRET"`
	HMACKeySecret string `ini:"HMAC_KEY_SECRET"`
	Algorithm     string `ini:"ALGORITHM"`
	Cost          int    `ini:"COST"`
	KeyLength     int    `ini:"KEY_LENGTH"`
	ExpiresIn     int    `ini:"EXPIRES_IN"`
}

type LOGConfig struct {
	Debug bool `ini:"DEBUG"`
	File  *os.File
}

type HTTPConfig struct {
	Listen               string `ini:"LISTEN"`
	BaseHost             string `ini:"BASE_HOST"`
	BasePath             string `ini:"BASE_PATH"`
	TrustedProxies       string `ini:"TRUSTED_PROXIES"`
	DisableFilesDirEmbed bool   `ini:"DISABLE_STATIC_FILES_DIR_EMBED"`
	FilesDirURI          string `ini:"STATIC_FILES_DIR_URI"`
	LooseCORS            bool   `ini:"LOOSE_CORS"`
}

type HTTPLimiterConfig struct {
	EnableLimiter bool `ini:"ENABLE_LIMITER"`
	LimitRate     int  `ini:"LIMIT_RATE"`
	LimitBurst    int  `ini:"LIMIT_BURST"`
	Timeout       int  `ini:"TIMEOUT"`
}

type BadgerDBConfig struct {
	WithInMemory bool   `ini:"WITH_IN_MEMORY"`
	Path         string `ini:"PATH"`
}

type AutoDifficultyConfig struct {
	Enabled bool `ini:"ENABLED"`

	// Short window: e.g. 60 seconds, limit 2
	WindowShort      int `ini:"WINDOW_SHORT"`
	WindowShortLimit int `ini:"WINDOW_SHORT_LIMIT"`

	// Long window: e.g. 3600 seconds (1 hour), limit 14
	WindowLong      int `ini:"WINDOW_LONG"`
	WindowLongLimit int `ini:"WINDOW_LONG_LIMIT"`

	// Thresholds (requests within long window)
	Tier1Threshold int `ini:"TIER_1_THRESHOLD"`
	Tier2Threshold int `ini:"TIER_2_THRESHOLD"`
	Tier3Threshold int `ini:"TIER_3_THRESHOLD"`
	Tier4Threshold int `ini:"TIER_4_THRESHOLD"`

	// Cost multipliers for each tier
	Tier0CostMultiplier int `ini:"TIER_0_COST_MULTIPLIER"`
	Tier1CostMultiplier int `ini:"TIER_1_COST_MULTIPLIER"`
	Tier2CostMultiplier int `ini:"TIER_2_COST_MULTIPLIER"`
	Tier3CostMultiplier int `ini:"TIER_3_COST_MULTIPLIER"`
	Tier4CostMultiplier int `ini:"TIER_4_COST_MULTIPLIER"`

	// Penalty persistence
	PenaltyTTL      int `ini:"PENALTY_TTL"`       // seconds before penalty expires
	PenaltyMaxLevel int `ini:"PENALTY_MAX_LEVEL"` // cap on accumulated penalty level

	// Server load thresholds
	ServerLoadConnHigh int `ini:"SERVER_LOAD_CONN_HIGH"` // active connections threshold
	ServerLoadRPSHigh  int `ini:"SERVER_LOAD_RPS_HIGH"`  // requests-per-second threshold

	// Sentinel feature toggles
	HeaderCheck bool `ini:"HEADER_CHECK"` // enable header risk analysis
	IPPenalty   bool `ini:"IP_PENALTY"`   // enable IP penalty recording

	// HIS (Human Interaction Signature) scoring
	HISMode             string  `ini:"HIS_MODE"`              // "enforce" (default) or "monitor" (log only, no enforcement)
	HISSuspectThreshold float64 `ini:"HIS_SUSPECT_THRESHOLD"` // score >= this → SUSPICIOUS (default 0.65)
	HISBotThreshold     float64 `ini:"HIS_BOT_THRESHOLD"`     // score >= this → BOT (default 0.75)
	HISCaptchaThreshold float64 `ini:"HIS_CAPTCHA_THRESHOLD"` // score >= this → require captcha (default 0.55)
}
