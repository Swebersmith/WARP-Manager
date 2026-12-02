package logging

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Level represents log severity.
type Level string

const (
	LevelInfo  Level = "info"
	LevelWarn  Level = "warn"
	LevelError Level = "error"
)

// Source identifies the component that emitted a log entry.
type Source string

const (
	SourcePanel    Source = "panel"
	SourceConfig   Source = "config"
	SourceFailover Source = "failover"
	SourceHY2      Source = "hysteria2"
	SourceWARP     Source = "warp"
	SourceUsque    Source = "usque"
)

// Entry is a structured log record.
type Entry struct {
	Timestamp time.Time `json:"timestamp"`
	Level     Level     `json:"level"`
	Source    Source    `json:"source"`
	Action    string    `json:"action,omitempty"`
	Message   string    `json:"message"`
}

var redactPatterns = []*regexp.Regexp{
	// Key=value / JSON / YAML style secrets
	regexp.MustCompile(`(?i)("?(?:password|passwd|secret|token|access_token|private_key|privatekey|api_key|apikey|license_key|jwt|cookie|authorization|set-cookie)"?\s*[:=]\s*"?)([^"\s,;'\n]+)`),
	// Bearer / Basic tokens
	regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*`),
	// PEM blocks
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----.*?-----END [A-Z0-9 ]+PRIVATE KEY-----`),
	// JWT tokens
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	// SOCKS/HTTP URL credentials user:pass@host
	regexp.MustCompile(`(?i)\b((?:socks5h?|https?)://[^:\s/@]+:)([^@\s/]+)(@)`),
}

// Redact removes sensitive credentials, passwords, keys, and tokens from text.
func Redact(input string) string {
	out := input
	out = redactPatterns[0].ReplaceAllString(out, "${1}[REDACTED]")
	out = redactPatterns[1].ReplaceAllString(out, "${1} [REDACTED]")
	out = redactPatterns[2].ReplaceAllString(out, "[REDACTED PRIVATE KEY]")
	out = redactPatterns[3].ReplaceAllString(out, "[REDACTED JWT]")
	out = redactPatterns[4].ReplaceAllString(out, "${1}[REDACTED]${3}")
	return out
}

// Store maintains a bounded in-memory ring buffer and a persistent JSONL audit log.
type Store struct {
	mu       sync.RWMutex
	filePath string
	maxMem   int
	entries  []Entry
}

// NewStore creates a log store backed by filePath (optional if empty).
func NewStore(filePath string, maxMem int) *Store {
	if maxMem <= 0 {
		maxMem = 1000
	}
	s := &Store{
		filePath: filePath,
		maxMem:   maxMem,
		entries:  make([]Entry, 0, 128),
	}
	if filePath != "" {
		s.loadExisting()
	}
	return s
}

func (s *Store) loadExisting() {
	f, err := os.Open(s.filePath)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	var loaded []Entry
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err == nil {
			loaded = append(loaded, e)
		}
	}
	if len(loaded) > s.maxMem {
		loaded = loaded[len(loaded)-s.maxMem:]
	}
	s.entries = append(s.entries, loaded...)
}

// Add records a new redacted log entry.
func (s *Store) Add(source Source, level Level, action, message string) {
	entry := Entry{
		Timestamp: time.Now().UTC(),
		Level:     level,
		Source:    source,
		Action:    action,
		Message:   Redact(message),
	}

	s.mu.Lock()
	if len(s.entries) >= s.maxMem {
		copy(s.entries, s.entries[1:])
		s.entries[len(s.entries)-1] = entry
	} else {
		s.entries = append(s.entries, entry)
	}
	filePath := s.filePath
	s.mu.Unlock()

	if filePath != "" {
		_ = s.appendFile(filePath, entry)
	}
}

func (s *Store) appendFile(path string, e Entry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(data)
	return err
}

// Query filters stored log entries.
type Query struct {
	Source Source
	Level  Level
	Since  time.Time
	Search string
	Limit  int
}

// List returns matching entries ordered newest-first.
func (s *Store) List(q Query) []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()

	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	searchLower := strings.ToLower(strings.TrimSpace(q.Search))

	result := make([]Entry, 0, min(limit, len(s.entries)))
	for i := len(s.entries) - 1; i >= 0; i-- {
		e := s.entries[i]
		if q.Source != "" && e.Source != q.Source {
			continue
		}
		if q.Level != "" && e.Level != q.Level {
			continue
		}
		if !q.Since.IsZero() && e.Timestamp.Before(q.Since) {
			continue
		}
		if searchLower != "" {
			if !strings.Contains(strings.ToLower(e.Message), searchLower) &&
				!strings.Contains(strings.ToLower(e.Action), searchLower) {
				continue
			}
		}
		result = append(result, e)
		if len(result) >= limit {
			break
		}
	}
	return result
}
