package config

import (
	"log"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Port            string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	RateLimit       int
	RateLimitWindow time.Duration
	JWTAlgorithm    string
}

func Load() Config {
	port := os.Getenv("APP_PORT")
	if port == "" {
		port = "8085"
	}

	accessTTL := os.Getenv("ACCESS_TOKEN_TTL")
	if accessTTL == "" {
		accessTTL = "15m"
	}

	refreshTTL := os.Getenv("REFRESH_TOKEN_TTL")
	if refreshTTL == "" {
		refreshTTL = "168h"
	}

	rateLimitStr := os.Getenv("RATE_LIMIT")
	if rateLimitStr == "" {
		rateLimitStr = "5"
	}

	rateLimitWindow := os.Getenv("RATE_LIMIT_WINDOW")
	if rateLimitWindow == "" {
		rateLimitWindow = "5m"
	}

	jwtAlgorithm := os.Getenv("JWT_ALGORITHM")
	if jwtAlgorithm == "" {
		jwtAlgorithm = "RS256"
	}

	accessDur, err := time.ParseDuration(accessTTL)
	if err != nil {
		log.Fatal("bad ACCESS_TOKEN_TTL: ", err)
	}

	refreshDur, err := time.ParseDuration(refreshTTL)
	if err != nil {
		log.Fatal("bad REFRESH_TOKEN_TTL: ", err)
	}

	rateLimitDur, err := time.ParseDuration(rateLimitWindow)
	if err != nil {
		log.Fatal("bad RATE_LIMIT_WINDOW: ", err)
	}

	rateLimit, err := strconv.Atoi(rateLimitStr)
	if err != nil {
		log.Fatal("bad RATE_LIMIT: ", err)
	}

	return Config{
		Port:            ":" + port,
		AccessTokenTTL:  accessDur,
		RefreshTokenTTL: refreshDur,
		RateLimit:       rateLimit,
		RateLimitWindow: rateLimitDur,
		JWTAlgorithm:    jwtAlgorithm,
	}
}
