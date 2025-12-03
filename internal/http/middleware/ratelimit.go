package middleware

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type RateLimitEntry struct {
	Count     int
	FirstSeen time.Time
	ResetAt   time.Time
}

type RateLimiter struct {
	mu       sync.RWMutex
	attempts map[string]*RateLimitEntry
	limit    int
	window   time.Duration
	cleanup  time.Duration
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		attempts: make(map[string]*RateLimitEntry),
		limit:    limit,
		window:   window,
		cleanup:  window * 2,
	}
	
	go rl.cleanupOldEntries()
	
	return rl
}

func (rl *RateLimiter) Allow(ip string) (bool, int, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	
	now := time.Now()
	entry, exists := rl.attempts[ip]
	
	if !exists {
		rl.attempts[ip] = &RateLimitEntry{
			Count:     1,
			FirstSeen: now,
			ResetAt:   now.Add(rl.window),
		}
		return true, rl.limit - 1, rl.window
	}
	
	if now.After(entry.ResetAt) {
		entry.Count = 1
		entry.FirstSeen = now
		entry.ResetAt = now.Add(rl.window)
		return true, rl.limit - 1, rl.window
	}
	
	if entry.Count >= rl.limit {
		remaining := 0
		timeToReset := entry.ResetAt.Sub(now)
		return false, remaining, timeToReset
	}
	
	entry.Count++
	remaining := rl.limit - entry.Count
	timeToReset := entry.ResetAt.Sub(now)
	
	return true, remaining, timeToReset
}

func (rl *RateLimiter) cleanupOldEntries() {
	ticker := time.NewTicker(rl.cleanup)
	defer ticker.Stop()
	
	for range ticker.C {
		rl.mu.Lock()
		now := time.Now()
		
		for ip, entry := range rl.attempts {
			if now.After(entry.ResetAt.Add(rl.window)) {
				delete(rl.attempts, ip)
			}
		}
		
		rl.mu.Unlock()
	}
}

func RateLimit(limit int, window time.Duration) func(http.Handler) http.Handler {
	limiter := NewRateLimiter(limit, window)
	
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Берем IP из X-Real-IP или RemoteAddr
			ip := r.RemoteAddr
			
			// Убираем порт если есть
			if idx := strings.LastIndex(ip, ":"); idx != -1 {
				ip = ip[:idx]
			}
			
			allowed, remaining, resetIn := limiter.Allow(ip)
			
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
			w.Header().Set("X-RateLimit-Reset", strconv.Itoa(int(resetIn.Seconds())))
			
			if !allowed {
				writeError(w, r, http.StatusTooManyRequests, 
					"rate_limit_exceeded",
					map[string]interface{}{
						"ip":       ip,
						"limit":    limit,
						"window":   window.String(),
						"reset_in": resetIn.String(),
					})
				return
			}
			
			next.ServeHTTP(w, r)
		})
	}
}
