package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const sessionTTL = 4 * time.Hour
const credentialVersion = "argon2id-v1\n"

type session struct {
	peer  string
	until time.Time
}

type auth struct {
	mu         sync.Mutex
	path       string
	salt, hash []byte
	sessions   map[string]session
	attempts   map[string]int
	reset      time.Time
	total      int
}

func loadAuth(path string) (*auth, error) {
	a := &auth{path: path, sessions: make(map[string]session), attempts: make(map[string]int)}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != int64(len(credentialVersion)+16+32) {
		return nil, errors.New("invalid or insecure password file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) != len(credentialVersion)+48 || !bytes.HasPrefix(data, []byte(credentialVersion)) {
		return nil, errors.New("unrecognized password file")
	}
	data = data[len(credentialVersion):]
	a.salt, a.hash = data[:16], data[16:]
	return a, nil
}

func (a *auth) configured() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hash != nil
}

func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 2, 32)
}

func (a *auth) matches(password string) bool {
	return a.hash != nil && len(password) <= 512 && subtle.ConstantTimeCompare(derive(password, a.salt), a.hash) == 1
}

// Keep expensive password operations serialized and memory use bounded.
func (a *auth) setPassword(current, next string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hash != nil && !a.matches(current) {
		return 401
	}
	if utf8.RuneCountInString(strings.TrimSpace(next)) < 14 || len(next) > 512 {
		return 400
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	hash := derive(next, salt)
	f, err := os.CreateTemp(filepath.Dir(a.path), ".credential-*")
	if err != nil {
		return 500
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(append([]byte(credentialVersion), salt...), hash...))
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return 500
	}
	if os.Rename(f.Name(), a.path) != nil {
		return 500
	}
	a.salt, a.hash = salt, hash
	clear(a.sessions)
	return 200
}

func (a *auth) login(peer, password string, now time.Time) (string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.reset) {
		clear(a.attempts)
		a.total = 0
		a.reset = now.Add(time.Minute)
	}
	if a.attempts[peer] >= 5 || a.total >= 20 {
		return "", 429
	}
	if !a.matches(password) {
		a.attempts[peer]++
		a.total++
		return "", 401
	}
	for token, s := range a.sessions {
		if !now.Before(s.until) {
			delete(a.sessions, token)
		}
	}
	if len(a.sessions) >= 64 {
		return "", 429
	}
	token := rand.Text() + rand.Text()
	a.sessions[token] = session{peer, now.Round(0).Add(sessionTTL)}
	return token, 200
}

func (a *auth) valid(peer, token string, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[token]
	return ok && s.peer == peer && now.Before(s.until)
}

func (a *auth) logout(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, token)
}
