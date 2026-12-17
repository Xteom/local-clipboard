package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxClips = 50
	maxText  = 16 * 1024
	lifetime = 30 * time.Minute
)

type clip struct {
	ID      string    `json:"id"`
	Text    string    `json:"text"`
	Created time.Time `json:"created"`
}
type response struct {
	Address     string `json:"address,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Temporary   bool   `json:"temporary,omitempty"`
	Token       string `json:"token,omitempty"`
	Setup       bool   `json:"setup,omitempty"`
	Desktop     bool   `json:"desktop,omitempty"`
	Clips       []clip `json:"clips,omitempty"`
	Revision    uint64 `json:"revision"`
}
type request struct {
	Password string  `json:"password"`
	Next     string  `json:"next"`
	Text     string  `json:"text"`
	ID       string  `json:"id"`
	Revision *uint64 `json:"revision"`
}

type clipboard struct {
	stop                 func()
	address, fingerprint string
	temporary            bool
	auth                 *auth
	mu                   sync.Mutex
	clips                []clip
	revision             uint64
}

func (s *clipboard) add(text string, now time.Time) {
	s.revision++
	c := clip{strconv.FormatUint(s.revision, 10), text, now.Round(0)}
	if len(s.clips) == maxClips {
		s.clips = s.clips[:maxClips-1]
	}
	s.clips = slices.Insert(s.clips, 0, c)
}

func (s *clipboard) expire(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	size := len(s.clips)
	s.clips = slices.DeleteFunc(s.clips, func(c clip) bool { return !now.Before(c.Created.Add(lifetime)) })
	if size != len(s.clips) {
		s.revision++
	}
}

func (s *clipboard) routes(desktop bool) http.Handler {
	mux := http.NewServeMux()
	serveAssets(mux)
	mux.HandleFunc("POST /api/{action}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(415)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 6*maxText+1024))
		if err != nil {
			w.WriteHeader(413)
			return
		}
		var req request
		if !utf8.Valid(body) || json.Unmarshal(body, &req) != nil {
			w.WriteHeader(400)
			return
		}
		peer, _, _ := net.SplitHostPort(r.RemoteAddr)
		raw := r.Header.Get("Authorization")
		token, _ := strings.CutPrefix(raw, "Bearer ")
		if token == raw {
			token = ""
		}
		result, code := s.handle(desktop, r.PathValue("action"), peer, token, req, time.Now())
		if code != 200 {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.PathValue("action") == "stop" {
			// Complete the response even if the process exits immediately.
			w.Header().Set("Content-Length", "2")
			io.WriteString(w, "{}")
			http.NewResponseController(w).Flush()
			s.stop()
			return
		}
		json.NewEncoder(w).Encode(result)
	})
	return mux
}

func (s *clipboard) handle(desktop bool, action, peer, token string, req request, now time.Time) (response, int) {
	var res response
	if action == "status" {
		res.Desktop = desktop
		res.Temporary = s.temporary
		if desktop {
			res.Address = s.address
			res.Fingerprint = s.fingerprint
		}
		res.Setup = !s.auth.configured()
		return res, 200
	}
	if action == "login" {
		var code int
		res.Token, code = s.auth.login(peer, req.Password, now)
		return res, code
	}
	if action == "logout" {
		if !s.auth.valid(peer, token, now) {
			return res, 401
		}
		s.auth.logout(token)
		return res, 200
	}
	s.expire(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	valid := s.auth.valid(peer, token, now)
	if action == "password" {
		if !desktop {
			return res, 403
		}
		if s.auth.configured() && !valid {
			return res, 401
		}
		code := s.auth.setPassword(req.Password, req.Next)
		if code == 200 {
			s.clips = nil
			s.revision++
		}
		return res, code
	}
	if !valid {
		return res, 401
	}
	switch action {
	case "stop":
		if !desktop {
			return res, 403
		}
		return res, 200
	case "list":
		if req.Revision != nil && *req.Revision == s.revision {
			return res, 204
		}
	case "share":
		if strings.TrimSpace(req.Text) == "" {
			return res, 400
		}
		if len(req.Text) > maxText {
			return res, 413
		}
		s.add(req.Text, now)
	case "delete":
		i := slices.IndexFunc(s.clips, func(c clip) bool { return c.ID == req.ID })
		if i < 0 {
			return res, 404
		}
		s.clips = slices.Delete(s.clips, i, i+1)
		s.revision++
	case "clear":
		s.clips = nil
		s.revision++
	default:
		return res, 404
	}
	res.Clips = slices.Clone(s.clips)
	res.Revision = s.revision
	return res, 200
}
