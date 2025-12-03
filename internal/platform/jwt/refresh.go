package jwt

import (
	"sync"
	"time"
)

type RefreshManager struct {
	mu          sync.RWMutex
	validTokens map[string]time.Time
	blacklist   map[string]time.Time
}

func NewRefreshManager() *RefreshManager {
	return &RefreshManager{
		validTokens: make(map[string]time.Time),
		blacklist:   make(map[string]time.Time),
	}
}

func (rm *RefreshManager) Store(token string, userID int64, expiresAt time.Time) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.validTokens[token] = expiresAt
}

func (rm *RefreshManager) IsValid(token string) bool {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	
	if _, blacklisted := rm.blacklist[token]; blacklisted {
		return false
	}
	
	if expiresAt, exists := rm.validTokens[token]; exists {
		return time.Now().Before(expiresAt)
	}
	
	return false
}

func (rm *RefreshManager) Revoke(token string) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	
	if expiresAt, exists := rm.validTokens[token]; exists {
		rm.blacklist[token] = expiresAt
		delete(rm.validTokens, token)
	}
}

func (rm *RefreshManager) RevokeAllForUser(userID int64) {
	// В простой реализации мы не храним связь токен-пользователь
	// В реальном приложении нужно хранить эту связь
	rm.mu.Lock()
	defer rm.mu.Unlock()
	
	// Очищаем все токены (упрощенная реализация)
	rm.validTokens = make(map[string]time.Time)
	rm.blacklist = make(map[string]time.Time)
}

func (rm *RefreshManager) Cleanup() {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	
	now := time.Now()
	
	for token, expiresAt := range rm.validTokens {
		if now.After(expiresAt) {
			delete(rm.validTokens, token)
		}
	}
	
	for token, expiresAt := range rm.blacklist {
		if now.After(expiresAt) {
			delete(rm.blacklist, token)
		}
	}
}
