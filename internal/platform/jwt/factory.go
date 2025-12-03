package jwt

import (
	"os"
	"time"
	
	"github.com/golang-jwt/jwt/v5"
)

type Validator interface {
	SignAccessToken(userID int64, email, role string) (string, error)
	SignRefreshToken(userID int64, email, role string) (string, error)
	Parse(tokenStr string) (jwt.MapClaims, error)
}

func NewValidator(algorithm string, accessTTL, refreshTTL time.Duration) (Validator, error) {
	switch algorithm {
	case "RS256":
		return NewSimpleRS256(accessTTL, refreshTTL)
	case "HS256":
		secret := os.Getenv("JWT_SECRET")
		if secret == "" {
			secret = "default-secret-key-change-in-production"
		}
		return NewHS256([]byte(secret), accessTTL, refreshTTL), nil
	default:
		// По умолчанию используем RS256
		return NewSimpleRS256(accessTTL, refreshTTL)
	}
}
