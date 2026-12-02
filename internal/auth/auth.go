package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/Swebersmith/WARP-Manager/internal/config"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	argonTime    uint32 = 2
	argonMemory  uint32 = 32 * 1024 // 32 MiB - friendly for 1GB VPS while strong
	argonThreads uint8  = 1
	argonKeyLen  uint32 = 32
	saltLen             = 16

	maxActiveSessions = 64
	maxRateBuckets    = 512
)

var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrRateLimited        = errors.New("too many failed login attempts, please try again later")
	ErrSessionInvalid     = errors.New("session expired or invalid")
	ErrWeakPassword       = errors.New("password must be at least 10 characters")
)

// Session represents an authenticated web session.
type Session struct {
	ID        string
	Username  string
	CSRFToken string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type rateBucket struct {
	attempts []time.Time
	lockedTo time.Time
}

// Manager handles authentication, sessions, CSRF tokens, and login rate limiting.
type Manager struct {
	mu           sync.Mutex
	store        *config.Store
	sessions     map[string]Session
	rateLimits   map[string]*rateBucket
	sessionTTL   time.Duration
	maxFailures  int
	lockDuration time.Duration
	window       time.Duration
}

// NewManager creates an auth manager backed by config.Store.
func NewManager(store *config.Store, sessionTTL time.Duration) *Manager {
	if sessionTTL <= 0 {
		sessionTTL = 24 * time.Hour
	}
	return &Manager{
		store:        store,
		sessions:     make(map[string]Session),
		rateLimits:   make(map[string]*rateBucket),
		sessionTTL:   sessionTTL,
		maxFailures:  5,
		lockDuration: 15 * time.Minute,
		window:       15 * time.Minute,
	}
}

// EnsureAdmin ensures an admin account exists; if created, returns (true, plaintextPassword, nil).
func (m *Manager) EnsureAdmin() (bool, string, error) {
	if _, err := m.store.LoadAuth(); err == nil {
		return false, "", nil
	}
	pw, err := GenerateRandomPassword(20)
	if err != nil {
		return false, "", err
	}
	if err := m.SetPassword("admin", pw); err != nil {
		return false, "", err
	}
	return true, pw, nil
}

// SetPassword hashes and stores a new password, invalidating all active sessions.
func (m *Manager) SetPassword(username, password string) error {
	if len(password) < 10 {
		return ErrWeakPassword
	}
	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	rec := config.AuthRecord{
		Username:     username,
		PasswordHash: hash,
		UpdatedAt:    time.Now().UTC(),
	}
	if err := m.store.SaveAuth(rec); err != nil {
		return err
	}
	m.mu.Lock()
	m.sessions = make(map[string]Session)
	m.mu.Unlock()
	return nil
}

// Login validates credentials with per-IP rate limiting and creates a new session.
func (m *Manager) Login(clientIP, username, password string) (Session, error) {
	now := time.Now().UTC()
	m.mu.Lock()
	if m.isLockedLocked(clientIP, now) {
		m.mu.Unlock()
		return Session{}, ErrRateLimited
	}
	m.mu.Unlock()

	rec, err := m.store.LoadAuth()
	if err != nil {
		return Session{}, fmt.Errorf("load auth record: %w", err)
	}

	userMatch := subtle.ConstantTimeCompare([]byte(username), []byte(rec.Username)) == 1
	passMatch := VerifyPassword(password, rec.PasswordHash)
	if !userMatch || !passMatch {
		m.mu.Lock()
		m.recordFailureLocked(clientIP, now)
		m.mu.Unlock()
		return Session{}, ErrInvalidCredentials
	}

	sessID, err := randomHex(32)
	if err != nil {
		return Session{}, err
	}
	csrf, err := randomHex(32)
	if err != nil {
		return Session{}, err
	}
	sess := Session{
		ID:        sessID,
		Username:  rec.Username,
		CSRFToken: csrf,
		CreatedAt: now,
		ExpiresAt: now.Add(m.sessionTTL),
	}

	m.mu.Lock()
	delete(m.rateLimits, clientIP)
	m.pruneSessionsLocked(now)
	if len(m.sessions) >= maxActiveSessions {
		// Evict oldest session.
		var oldestID string
		var oldestTime time.Time
		for id, s := range m.sessions {
			if oldestID == "" || s.CreatedAt.Before(oldestTime) {
				oldestID = id
				oldestTime = s.CreatedAt
			}
		}
		if oldestID != "" {
			delete(m.sessions, oldestID)
		}
	}
	m.sessions[sessID] = sess
	m.mu.Unlock()

	return sess, nil
}

// ValidateSession verifies a session ID and returns the session.
func (m *Manager) ValidateSession(sessionID string) (Session, error) {
	if sessionID == "" {
		return Session{}, ErrSessionInvalid
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[sessionID]
	if !ok || now.After(sess.ExpiresAt) {
		delete(m.sessions, sessionID)
		return Session{}, ErrSessionInvalid
	}
	return sess, nil
}

// ValidateCSRF performs constant-time CSRF token verification against a session.
func ValidateCSRF(sess Session, token string) bool {
	if sess.CSRFToken == "" || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sess.CSRFToken), []byte(token)) == 1
}

// Logout destroys a session.
func (m *Manager) Logout(sessionID string) {
	m.mu.Lock()
	delete(m.sessions, sessionID)
	m.mu.Unlock()
}

// ChangePassword verifies current password and updates to new password.
func (m *Manager) ChangePassword(currentPassword, newPassword string) error {
	rec, err := m.store.LoadAuth()
	if err != nil {
		return err
	}
	if !VerifyPassword(currentPassword, rec.PasswordHash) {
		return ErrInvalidCredentials
	}
	return m.SetPassword(rec.Username, newPassword)
}

func (m *Manager) isLockedLocked(ip string, now time.Time) bool {
	b, ok := m.rateLimits[ip]
	if !ok {
		return false
	}
	if now.Before(b.lockedTo) {
		return true
	}
	return false
}

func (m *Manager) recordFailureLocked(ip string, now time.Time) {
	if len(m.rateLimits) >= maxRateBuckets {
		for k, v := range m.rateLimits {
			if now.After(v.lockedTo) && (len(v.attempts) == 0 || now.Sub(v.attempts[len(v.attempts)-1]) > m.window) {
				delete(m.rateLimits, k)
			}
		}
	}
	b, ok := m.rateLimits[ip]
	if !ok {
		b = &rateBucket{}
		m.rateLimits[ip] = b
	}
	cutoff := now.Add(-m.window)
	kept := b.attempts[:0]
	for _, ts := range b.attempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	b.attempts = kept
	if len(b.attempts) >= m.maxFailures {
		b.lockedTo = now.Add(m.lockDuration)
		b.attempts = nil
	}
}

func (m *Manager) pruneSessionsLocked(now time.Time) {
	for id, s := range m.sessions {
		if now.After(s.ExpiresAt) {
			delete(m.sessions, id)
		}
	}
}

// HashPassword produces an Argon2id PHC-encoded password hash.
func HashPassword(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword verifies Argon2id or bcrypt hashes in constant time.
func VerifyPassword(password, encoded string) bool {
	if strings.HasPrefix(encoded, "$2a$") || strings.HasPrefix(encoded, "$2b$") || strings.HasPrefix(encoded, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password)) == nil
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var memory, iterations uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &iterations, &threads); err != nil {
		return false
	}
	if memory == 0 || iterations == 0 || threads == 0 || memory > 256*1024 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	computed := argon2.IDKey([]byte(password), salt, iterations, memory, threads, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(computed, expectedHash) == 1
}

// GenerateRandomPassword creates a high-entropy URL-safe/terminal-friendly password.
func GenerateRandomPassword(length int) (string, error) {
	if length < 16 {
		length = 20
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_=+"
	out := make([]byte, length)
	maxIdx := big.NewInt(int64(len(alphabet)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", err
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
