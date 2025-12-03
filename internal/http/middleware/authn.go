package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"pz10-auth/internal/platform/jwt"
)

func AuthN(v jwt.Validator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Header.Get("Authorization")
			if h == "" || !strings.HasPrefix(h, "Bearer ") {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "No Bearer token provided")
				return
			}
			
			raw := strings.TrimPrefix(h, "Bearer ")
			claims, err := v.Parse(raw)
			if err != nil {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "Invalid token")
				return
			}
			
			if tokenType, ok := claims["type"].(string); !ok || tokenType != "access" {
				writeError(w, r, http.StatusUnauthorized, "invalid_token_type", "Not an access token")
				return
			}
			
			// Конвертируем в map[string]interface{}
			claimsMap := make(map[string]interface{})
			for k, v := range claims {
				claimsMap[k] = v
			}
			
			ctx := context.WithValue(r.Context(), "claims", claimsMap)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func writeError(w http.ResponseWriter, r *http.Request, status int, errorCode, message interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	
	resp := map[string]interface{}{
		"error":   errorCode,
		"message": message,
		"path":    r.URL.Path,
	}
	
	json.NewEncoder(w).Encode(resp)
}
