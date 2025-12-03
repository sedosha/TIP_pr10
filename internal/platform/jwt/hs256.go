package jwt

import (
	"time"
	"github.com/golang-jwt/jwt/v5"
)

type HS256 struct {
	secret     []byte
	accessTTL  time.Duration
	refreshTTL time.Duration
}

func NewHS256(secret []byte, accessTTL, refreshTTL time.Duration) *HS256 {
	return &HS256{
		secret:     secret,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
	}
}

func (h *HS256) SignAccessToken(userID int64, email, role string) (string, error) {
	return h.signToken(userID, email, role, "access", h.accessTTL)
}

func (h *HS256) SignRefreshToken(userID int64, email, role string) (string, error) {
	return h.signToken(userID, email, role, "refresh", h.refreshTTL)
}

func (h *HS256) signToken(userID int64, email, role, tokenType string, ttl time.Duration) (string, error) {
	now := time.Now()
	claims := jwt.MapClaims{
		"sub":   userID,
		"email": email,
		"role":  role,
		"type":  tokenType,
		"iat":   now.Unix(),
		"exp":   now.Add(ttl).Unix(),
		"iss":   "pz10-auth",
		"aud":   "pz10-clients",
	}
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return t.SignedString(h.secret)
}

func (h *HS256) Parse(tokenStr string) (jwt.MapClaims, error) {
	t, err := jwt.Parse(
		tokenStr,
		func(t *jwt.Token) (any, error) { return h.secret, nil },
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithAudience("pz10-clients"),
		jwt.WithIssuer("pz10-auth"),
	)
	
	if err != nil || !t.Valid {
		return nil, err
	}
	
	return t.Claims.(jwt.MapClaims), nil
}
