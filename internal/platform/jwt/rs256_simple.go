package jwt

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"sync"
	"time"
	
	"github.com/golang-jwt/jwt/v5"
)

type SimpleRS256 struct {
	mu          sync.RWMutex
	privateKeys map[string]*rsa.PrivateKey
	publicKeys  map[string]*rsa.PublicKey
	currentKid  string
	accessTTL   time.Duration
	refreshTTL  time.Duration
}

func NewSimpleRS256(accessTTL, refreshTTL time.Duration) (*SimpleRS256, error) {
	rs256 := &SimpleRS256{
		privateKeys: make(map[string]*rsa.PrivateKey),
		publicKeys:  make(map[string]*rsa.PublicKey),
		accessTTL:   accessTTL,
		refreshTTL:  refreshTTL,
	}
	
	// Загружаем ключи
	if err := rs256.loadKeys(); err != nil {
		return nil, err
	}
	
	return rs256, nil
}

func (r *SimpleRS256) loadKeys() error {
	// Загружаем первый ключ
	privKey1, err := loadPrivateKey("internal/platform/keys/private_key_1.pem")
	if err != nil {
		return fmt.Errorf("failed to load key 1: %w", err)
	}
	
	kid1 := "key-1"
	r.privateKeys[kid1] = privKey1
	r.publicKeys[kid1] = &privKey1.PublicKey
	
	// Загружаем второй ключ
	privKey2, err := loadPrivateKey("internal/platform/keys/private_key_2.pem")
	if err != nil {
		return fmt.Errorf("failed to load key 2: %w", err)
	}
	
	kid2 := "key-2"
	r.privateKeys[kid2] = privKey2
	r.publicKeys[kid2] = &privKey2.PublicKey
	
	// Устанавливаем текущий ключ
	r.currentKid = kid1
	
	return nil
}

func (r *SimpleRS256) SignAccessToken(userID int64, email, role string) (string, error) {
	return r.signToken(userID, email, role, "access", r.accessTTL)
}

func (r *SimpleRS256) SignRefreshToken(userID int64, email, role string) (string, error) {
	return r.signToken(userID, email, role, "refresh", r.refreshTTL)
}

func (r *SimpleRS256) signToken(userID int64, email, role, tokenType string, ttl time.Duration) (string, error) {
	r.mu.RLock()
	privateKey, exists := r.privateKeys[r.currentKid]
	r.mu.RUnlock()
	
	if !exists {
		return "", fmt.Errorf("no active private key")
	}
	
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
	
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = r.currentKid
	
	return token.SignedString(privateKey)
}

func (r *SimpleRS256) Parse(tokenStr string) (jwt.MapClaims, error) {
	token, err := jwt.Parse(tokenStr, func(token *jwt.Token) (interface{}, error) {
		// Проверяем метод
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		
		// Получаем kid из заголовка
		kid, ok := token.Header["kid"].(string)
		if !ok {
			return nil, fmt.Errorf("kid not found in token header")
		}
		
		r.mu.RLock()
		publicKey, exists := r.publicKeys[kid]
		r.mu.RUnlock()
		
		if !exists {
			return nil, fmt.Errorf("public key not found for kid: %s", kid)
		}
		
		return publicKey, nil
	})
	
	if err != nil {
		return nil, err
	}
	
	if !token.Valid {
		return nil, fmt.Errorf("invalid token")
	}
	
	return token.Claims.(jwt.MapClaims), nil
}

func loadPrivateKey(filename string) (*rsa.PrivateKey, error) {
	keyData, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	
	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block")
	}
	
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func (r *SimpleRS256) GetJWKS() map[string]interface{} {
	r.mu.RLock()
	defer r.mu.RUnlock()
	
	keys := make([]map[string]interface{}, 0, len(r.publicKeys))
	for kid, pubKey := range r.publicKeys {
		key := map[string]interface{}{
			"kty": "RSA",
			"kid": kid,
			"use": "sig",
			"alg": "RS256",
			"n":   pubKey.N.String(),
			"e":   fmt.Sprintf("%d", pubKey.E),
		}
		keys = append(keys, key)
	}
	
	return map[string]interface{}{
		"keys": keys,
	}
}
