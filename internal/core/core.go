package core

import (
	"context"
)

type UserData struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

func GetClaims(ctx context.Context) (map[string]interface{}, bool) {
	val := ctx.Value("claims")
	if val == nil {
		return nil, false
	}
	claims, ok := val.(map[string]interface{})
	return claims, ok
}
