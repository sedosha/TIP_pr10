package http

import (
	"encoding/json"
	"net/http"
	"time"
	
	"github.com/go-chi/chi/v5"
	
	"pz10-auth/internal/core"
	"pz10-auth/internal/http/middleware"
	"pz10-auth/internal/platform/config"
	"pz10-auth/internal/platform/jwt"
	"pz10-auth/internal/repo"
)

func NewRouter(cfg config.Config) *chi.Mux {
	r := chi.NewRouter()
	
	// Middleware
	r.Use(middleware.LoggingMiddleware)
	
	// Репозиторий
	userRepo := repo.NewMemoryRepo()
	
	// JWT валидатор
	jwtValidator, err := jwt.NewValidator(cfg.JWTAlgorithm, cfg.AccessTokenTTL, cfg.RefreshTokenTTL)
	if err != nil {
		panic(err)
	}
	
	// Refresh manager
	refreshMgr := jwt.NewRefreshManager()
	
	// Сервис
	svc := core.NewService(userRepo, jwtValidator, refreshMgr)
	
	// JWKS endpoint для RS256
	if cfg.JWTAlgorithm == "RS256" {
		if rs256, ok := jwtValidator.(interface{ GetJWKS() map[string]interface{} }); ok {
			r.Get("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(rs256.GetJWKS())
			})
		}
	}
	
	// Public routes with rate limiting for login
	r.Group(func(pub chi.Router) {
		pub.Use(middleware.RateLimit(cfg.RateLimit, cfg.RateLimitWindow))
		pub.Post("/api/v1/login", svc.LoginHandler)
	})
	
	r.Post("/api/v1/refresh", svc.RefreshHandler)
	
	// Protected routes
	r.Group(func(priv chi.Router) {
		priv.Use(middleware.AuthN(jwtValidator))
		priv.Use(middleware.AuthZRoles("admin", "user"))
		
		priv.Get("/api/v1/me", svc.MeHandler)
		priv.Get("/api/v1/users/{id}", svc.GetUserHandler)
		priv.Post("/api/v1/logout", svc.LogoutHandler)
	})
	
	// Admin-only routes
	r.Group(func(admin chi.Router) {
		admin.Use(middleware.AuthN(jwtValidator))
		admin.Use(middleware.AuthZRoles("admin"))
		admin.Get("/api/v1/admin/stats", svc.AdminStats)
	})
	
	// Health check
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":    "ok",
			"timestamp": time.Now().Unix(),
			"version":   "1.0.0",
		})
	})
	
	// Cleanup горутина
	go func() {
		ticker := time.NewTicker(1 * time.Hour)
		defer ticker.Stop()
		
		for range ticker.C {
			refreshMgr.Cleanup()
		}
	}()
	
	return r
}
