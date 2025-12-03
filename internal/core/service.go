package core

import (
	"encoding/json"
	"net/http"
	"time"
	
	"github.com/golang-jwt/jwt/v5"
)

// Интерфейсы
type UserRepo interface {
	CheckPassword(email, pass string) (UserData, error)
	GetUserByID(id int64) (UserData, error)
}

type JWTValidator interface {
	SignAccessToken(userID int64, email, role string) (string, error)
	SignRefreshToken(userID int64, email, role string) (string, error)
	Parse(tokenStr string) (jwt.MapClaims, error)
}

type RefreshManager interface {
	Store(token string, userID int64, expiresAt time.Time)
	IsValid(token string) bool
	Revoke(token string)
	RevokeAllForUser(userID int64)
}

type Service struct {
	repo       UserRepo
	jwt        JWTValidator
	refreshMgr RefreshManager
}

func NewService(repo UserRepo, jwt JWTValidator, rm RefreshManager) *Service {
	return &Service{repo: repo, jwt: jwt, refreshMgr: rm}
}

func (s *Service) LoginHandler(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Email == "" || in.Password == "" {
		s.writeError(w, r, 400, "invalid_credentials", "Email and password are required")
		return
	}
	
	u, err := s.repo.CheckPassword(in.Email, in.Password)
	if err != nil {
		s.writeError(w, r, 401, "unauthorized", "Invalid email or password")
		return
	}
	
	accessToken, err := s.jwt.SignAccessToken(u.ID, u.Email, u.Role)
	if err != nil {
		s.writeError(w, r, 500, "token_error", "Failed to create access token")
		return
	}
	
	refreshToken, err := s.jwt.SignRefreshToken(u.ID, u.Email, u.Role)
	if err != nil {
		s.writeError(w, r, 500, "token_error", "Failed to create refresh token")
		return
	}
	
	expiresAt := time.Now().Add(7 * 24 * time.Hour)
	s.refreshMgr.Store(refreshToken, u.ID, expiresAt)
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    900,
	})
}

func (s *Service) MeHandler(w http.ResponseWriter, r *http.Request) {
	claims, ok := GetClaims(r.Context())
	if !ok {
		s.writeError(w, r, 401, "unauthorized", "No authentication token provided")
		return
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(claims)
}

func (s *Service) RefreshHandler(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.RefreshToken == "" {
		s.writeError(w, r, 400, "invalid_request", "Refresh token is required")
		return
	}
	
	if !s.refreshMgr.IsValid(in.RefreshToken) {
		s.writeError(w, r, 401, "invalid_refresh_token", "Refresh token is invalid or revoked")
		return
	}
	
	claims, err := s.jwt.Parse(in.RefreshToken)
	if err != nil {
		s.writeError(w, r, 401, "invalid_refresh_token", "Failed to parse refresh token")
		return
	}
	
	if tokenType, ok := claims["type"].(string); !ok || tokenType != "refresh" {
		s.writeError(w, r, 401, "invalid_token_type", "Token is not a refresh token")
		return
	}
	
	// Извлекаем данные
	var userID int64
	var email, role string
	
	if sub, ok := claims["sub"].(float64); ok {
		userID = int64(sub)
	}
	if e, ok := claims["email"].(string); ok {
		email = e
	}
	if rl, ok := claims["role"].(string); ok {
		role = rl
	}
	
	// Отзываем старый токен
	s.refreshMgr.Revoke(in.RefreshToken)
	
	// Создаем новую пару
	accessToken, err := s.jwt.SignAccessToken(userID, email, role)
	if err != nil {
		s.writeError(w, r, 500, "token_error", "Failed to create access token")
		return
	}
	
	newRefreshToken, err := s.jwt.SignRefreshToken(userID, email, role)
	if err != nil {
		s.writeError(w, r, 500, "token_error", "Failed to create refresh token")
		return
	}
	
	expiresAt := time.Now().Add(7 * 24 * time.Hour)
	s.refreshMgr.Store(newRefreshToken, userID, expiresAt)
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(TokenPair{
		AccessToken:  accessToken,
		RefreshToken: newRefreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    900,
	})
}

func (s *Service) AdminStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"users":   2,
		"version": "1.0",
		"status":  "active",
	})
}

func (s *Service) GetUserHandler(w http.ResponseWriter, r *http.Request) {
	s.writeError(w, r, 501, "not_implemented", "ABAC not implemented yet")
}

func (s *Service) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	claims, ok := GetClaims(r.Context())
	if !ok {
		s.writeError(w, r, 401, "unauthorized", "No authentication token provided")
		return
	}
	
	if userID, ok := claims["sub"].(float64); ok {
		s.refreshMgr.RevokeAllForUser(int64(userID))
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message": "Successfully logged out",
	})
}

func (s *Service) writeError(w http.ResponseWriter, r *http.Request, status int, errorCode, message interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	
	resp := map[string]interface{}{
		"error":   errorCode,
		"message": message,
		"path":    r.URL.Path,
	}
	
	json.NewEncoder(w).Encode(resp)
}
