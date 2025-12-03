package main

import (
	"log"
	"net/http"

	apphttp "pz10-auth/internal/http"
	"pz10-auth/internal/platform/config"
)

func main() {
	// Загружаем конфигурацию
	cfg := config.Load()
	
	// Создаем роутер
	router := apphttp.NewRouter(cfg)
	
	// Запускаем сервер
	addr := cfg.Port
	if addr[0] != ':' {
		addr = ":" + addr
	}
	
	log.Printf("Сервер запущен на %s", addr)
	log.Printf("JWT алгоритм: %s", cfg.JWTAlgorithm)
	log.Printf("ccess token TTL: %v", cfg.AccessTokenTTL)
	log.Printf("Refresh token TTL: %v", cfg.RefreshTokenTTL)
	log.Printf("Rate limit: %d запросов за %v", cfg.RateLimit, cfg.RateLimitWindow)
	
	if err := http.ListenAndServe(addr, router); err != nil {
		log.Fatalf("❌ Ошибка запуска сервера: %v", err)
	}
}
