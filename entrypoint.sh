#!/bin/sh
set -e

WORK_DIR="/app"
APP_INI="$WORK_DIR/app.ini"
DEFAULT_INI="$WORK_DIR/app.ini.default"

cd "$WORK_DIR"

# -------------------------------------------------------------------
# 1. Copy default config if app.ini does not exist yet
# -------------------------------------------------------------------
if [ ! -f "$APP_INI" ]; then
    cp "$DEFAULT_INI" "$APP_INI"
    echo "[entrypoint] app.ini created from default template"
fi

# -------------------------------------------------------------------
# 2. Generate random secrets if not provided via environment variables
# -------------------------------------------------------------------
gen_secret() {
    head -c 48 /dev/urandom | base64 | tr -d '\n/+=' | head -c 32
}

if [ -n "$AFCAP_HMAC_SECRET" ]; then
    HMAC_SECRET="$AFCAP_HMAC_SECRET"
else
    # Only replace if the placeholder is still there
    if grep -q 'change-me-hmac-secret' "$APP_INI"; then
        HMAC_SECRET=$(gen_secret)
        echo "[entrypoint] Generated random HMAC_SECRET"
    fi
fi

if [ -n "$AFCAP_HMAC_KEY_SECRET" ]; then
    HMAC_KEY_SECRET="$AFCAP_HMAC_KEY_SECRET"
else
    if grep -q 'change-me-key-secret' "$APP_INI"; then
        HMAC_KEY_SECRET=$(gen_secret)
        echo "[entrypoint] Generated random HMAC_KEY_SECRET"
    fi
fi

if [ -n "$HMAC_SECRET" ]; then
    sed -i "s|^[[:space:]]*HMAC_SECRET[[:space:]]*=[[:space:]]*.*|HMAC_SECRET = $HMAC_SECRET|" "$APP_INI"
fi
if [ -n "$HMAC_KEY_SECRET" ]; then
    sed -i "s|^[[:space:]]*HMAC_KEY_SECRET[[:space:]]*=[[:space:]]*.*|HMAC_KEY_SECRET = $HMAC_KEY_SECRET|" "$APP_INI"
fi

# -------------------------------------------------------------------
# 3. Override any other settings from environment variables
# -------------------------------------------------------------------
# Helper: override_ini <INI_KEY_NAME> <ENV_VAR>
#   Replaces "<KEY> = <value>" in app.ini if the env var is set.
override_ini() {
    key="$1"
    val="$2"
    if [ -n "$val" ]; then
        sed -i "s|^[[:space:]]*${key}[[:space:]]*=[[:space:]]*.*|${key} = ${val}|" "$APP_INI"
        echo "[entrypoint] Set $key = $val"
    fi
}

# Logging
override_ini "DEBUG"                "$AFCAP_DEBUG"

# ALTCHA
override_ini "ALGORITHM"            "$AFCAP_ALGORITHM"
override_ini "COST"                 "$AFCAP_COST"
override_ini "KEY_LENGTH"           "$AFCAP_KEY_LENGTH"
override_ini "EXPIRES_IN"           "$AFCAP_EXPIRES_IN"

# HTTP
override_ini "BASE_HOST"            "$AFCAP_BASE_HOST"
override_ini "BASE_PATH"            "$AFCAP_BASE_PATH"
override_ini "TRUSTED_PROXIES"      "$AFCAP_TRUSTED_PROXIES"
override_ini "DISABLE_STATIC_FILES_DIR_EMBED" "$AFCAP_DISABLE_STATIC_FILES_DIR_EMBED"
override_ini "STATIC_FILES_DIR_URI" "$AFCAP_STATIC_FILES_DIR_URI"
override_ini "LOOSE_CORS"           "$AFCAP_LOOSE_CORS"

# HTTP Limiter
override_ini "ENABLE_LIMITER"       "$AFCAP_ENABLE_LIMITER"
override_ini "LIMIT_RATE"           "$AFCAP_LIMIT_RATE"
override_ini "LIMIT_BURST"          "$AFCAP_LIMIT_BURST"
override_ini "TIMEOUT"              "$AFCAP_TIMEOUT"

# BadgerDB
override_ini "WITH_IN_MEMORY"       "$AFCAP_WITH_IN_MEMORY"
override_ini "PATH"                 "$AFCAP_DB_PATH"

# Auto Difficulty
override_ini "ENABLED"              "$AFCAP_AUTO_DIFFICULTY_ENABLED"
override_ini "HEADER_CHECK"          "$AFCAP_HEADER_CHECK"
override_ini "IP_PENALTY"            "$AFCAP_IP_PENALTY"
override_ini "PENALTY_TTL"           "$AFCAP_PENALTY_TTL"
override_ini "PENALTY_MAX_LEVEL"     "$AFCAP_PENALTY_MAX_LEVEL"
override_ini "HIS_MODE"              "$AFCAP_HIS_MODE"
override_ini "HIS_SUSPECT_THRESHOLD" "$AFCAP_HIS_SUSPECT_THRESHOLD"
override_ini "HIS_BOT_THRESHOLD"     "$AFCAP_HIS_BOT_THRESHOLD"
override_ini "HIS_CAPTCHA_THRESHOLD" "$AFCAP_HIS_CAPTCHA_THRESHOLD"
override_ini "WINDOW_SHORT"         "$AFCAP_WINDOW_SHORT"
override_ini "WINDOW_SHORT_LIMIT"   "$AFCAP_WINDOW_SHORT_LIMIT"
override_ini "WINDOW_LONG"          "$AFCAP_WINDOW_LONG"
override_ini "WINDOW_LONG_LIMIT"    "$AFCAP_WINDOW_LONG_LIMIT"
override_ini "TIER_1_THRESHOLD"     "$AFCAP_TIER_1_THRESHOLD"
override_ini "TIER_2_THRESHOLD"     "$AFCAP_TIER_2_THRESHOLD"
override_ini "TIER_3_THRESHOLD"     "$AFCAP_TIER_3_THRESHOLD"
override_ini "TIER_4_THRESHOLD"     "$AFCAP_TIER_4_THRESHOLD"
override_ini "TIER_0_COST_MULTIPLIER" "$AFCAP_TIER_0_COST_MULTIPLIER"
override_ini "TIER_1_COST_MULTIPLIER" "$AFCAP_TIER_1_COST_MULTIPLIER"
override_ini "TIER_2_COST_MULTIPLIER" "$AFCAP_TIER_2_COST_MULTIPLIER"
override_ini "TIER_3_COST_MULTIPLIER" "$AFCAP_TIER_3_COST_MULTIPLIER"
override_ini "TIER_4_COST_MULTIPLIER" "$AFCAP_TIER_4_COST_MULTIPLIER"
override_ini "SERVER_LOAD_CONN_HIGH" "$AFCAP_SERVER_LOAD_CONN_HIGH"
override_ini "SERVER_LOAD_RPS_HIGH"  "$AFCAP_SERVER_LOAD_RPS_HIGH"

# -------------------------------------------------------------------
# 4. Start the server
# -------------------------------------------------------------------
echo "[entrypoint] Starting afcap server..."
exec "$WORK_DIR/afcap"
