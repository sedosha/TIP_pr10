package repo

import (
	"errors"
	"sync"
	"time"

	"pz10-auth/internal/core"
	"golang.org/x/crypto/bcrypt"
)

type MemoryRepo struct {
	mu      sync.RWMutex
	users   map[int64]*core.UserData
	byEmail map[string]*core.UserData
	counter int64
}

func NewMemoryRepo() *MemoryRepo {
	r := &MemoryRepo{
		users:   make(map[int64]*core.UserData),
		byEmail: make(map[string]*core.UserData),
		counter: 1,
	}
	r.initData()
	return r
}

func (r *MemoryRepo) initData() {
	// Admin пользователь
	adminPass, _ := hashPassword("secret123")
	r.users[1] = &core.UserData{
		ID:    1,
		Email: "admin@example.com",
		Role:  "admin",
	}
	r.byEmail["admin@example.com"] = r.users[1]
	
	// Сохраняем хэш пароля отдельно
	r.savePassword("admin@example.com", adminPass)
	
	// Regular пользователь
	userPass, _ := hashPassword("userpass123")
	r.users[2] = &core.UserData{
		ID:    2,
		Email: "user@example.com",
		Role:  "user",
	}
	r.byEmail["user@example.com"] = r.users[2]
	
	r.savePassword("user@example.com", userPass)
	
	r.counter = 3
}

// Отдельное хранение паролей
var (
	passwordStore = struct {
		sync.RWMutex
		passwords map[string]string
	}{
		passwords: make(map[string]string),
	}
)

func (r *MemoryRepo) savePassword(email, hash string) {
	passwordStore.Lock()
	defer passwordStore.Unlock()
	passwordStore.passwords[email] = hash
}

func (r *MemoryRepo) getPasswordHash(email string) (string, bool) {
	passwordStore.RLock()
	defer passwordStore.RUnlock()
	hash, ok := passwordStore.passwords[email]
	return hash, ok
}

func hashPassword(password string) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func (r *MemoryRepo) CheckPassword(email, password string) (core.UserData, error) {
	r.mu.RLock()
	user, exists := r.byEmail[email]
	r.mu.RUnlock()
	
	if !exists {
		return core.UserData{}, errors.New("user not found")
	}
	
	hash, ok := r.getPasswordHash(email)
	if !ok {
		return core.UserData{}, errors.New("password not found")
	}
	
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	if err != nil {
		return core.UserData{}, errors.New("invalid password")
	}
	
	return *user, nil
}

func (r *MemoryRepo) GetUserByID(id int64) (core.UserData, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	
	user, exists := r.users[id]
	if !exists {
		return core.UserData{}, errors.New("user not found")
	}
	
	return *user, nil
}

func (r *MemoryRepo) CreateUser(email, password, role string) (core.UserData, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	
	if _, exists := r.byEmail[email]; exists {
		return core.UserData{}, errors.New("user already exists")
	}
	
	hash, err := hashPassword(password)
	if err != nil {
		return core.UserData{}, err
	}
	
	user := &core.UserData{
		ID:    r.counter,
		Email: email,
		Role:  role,
	}
	
	r.users[r.counter] = user
	r.byEmail[email] = user
	r.savePassword(email, hash)
	
	r.counter++
	
	return *user, nil
}

func (r *MemoryRepo) UpdateUser(id int64, email, role string) (core.UserData, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	
	user, exists := r.users[id]
	if !exists {
		return core.UserData{}, errors.New("user not found")
	}
	
	if email != "" && email != user.Email {
		if _, emailExists := r.byEmail[email]; emailExists {
			return core.UserData{}, errors.New("email already in use")
		}
		delete(r.byEmail, user.Email)
		user.Email = email
		r.byEmail[email] = user
	}
	
	if role != "" {
		user.Role = role
	}
	
	return *user, nil
}

func (r *MemoryRepo) DeleteUser(id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	
	user, exists := r.users[id]
	if !exists {
		return errors.New("user not found")
	}
	
	delete(r.byEmail, user.Email)
	delete(r.users, id)
	delete(passwordStore.passwords, user.Email)
	
	return nil
}

func (r *MemoryRepo) ListUsers(limit, offset int) ([]core.UserData, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	
	var users []core.UserData
	count := 0
	
	for i := int64(1); i < r.counter; i++ {
		if user, exists := r.users[i]; exists {
			if count >= offset {
				users = append(users, *user)
			}
			count++
			if len(users) >= limit && limit > 0 {
				break
			}
		}
	}
	
	return users, nil
}

// Дополнительные методы для тестирования
func (r *MemoryRepo) GetStats() map[string]interface{} {
	r.mu.RLock()
	defer r.mu.RUnlock()
	
	return map[string]interface{}{
		"total_users": len(r.users),
		"counter":     r.counter,
		"timestamp":   time.Now().Unix(),
	}
}
