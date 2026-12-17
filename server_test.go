package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTwoDevices(t *testing.T) {
	a, err := loadAuth(filepath.Join(t.TempDir(), "password"))
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	s := &clipboard{auth: a, stop: func() { stopped = true }}
	const local = "http://127.0.0.1:8787"
	const remote = "https://192.168.1.10:8443"
	desktop := restricted(netip.MustParsePrefix("127.0.0.1/32"), "127.0.0.1:8787", s.routes(true))
	wifi := restricted(netip.MustParsePrefix("192.168.1.10/24"), "192.168.1.10:8443", s.routes(false))
	call := func(base, action, token string, body map[string]string, want int) response {
		t.Helper()
		data, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", base+"/api/"+action, strings.NewReader(string(data)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		if base == local {
			req.RemoteAddr = "127.0.0.1:34567"
			desktop.ServeHTTP(w, req)
		} else {
			req.RemoteAddr = "192.168.1.11:34567"
			wifi.ServeHTTP(w, req)
		}
		if w.Code != want {
			t.Fatalf("%s %s: got %d, want %d", base, action, w.Code, want)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable")
		}
		var result response
		if w.Code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	setup := map[string]string{"next": firstPW}
	call(remote, "password", "", setup, 403)
	call(local, "password", "", setup, 200)
	call(local, "password", "", setup, 401)
	for _, action := range []string{"list", "share", "delete", "clear", "logout"} {
		call(remote, action, "", nil, 401)
	}
	password := map[string]string{"password": firstPW}
	desk := call(local, "login", "", password, 200).Token
	clientToken := call(remote, "login", "", password, 200).Token
	call(remote, "list", desk, nil, 401)
	call(remote, "stop", clientToken, nil, 403)
	call(local, "stop", "", nil, 401)
	if stopped {
		t.Fatal("unauthorized stop")
	}
	call(remote, "share", clientToken, map[string]string{"text": "  "}, 400)
	call(remote, "share", clientToken, map[string]string{"text": strings.Repeat("a", 16385)}, 413)
	text := "  https://example.org/paper?x=1&y=2\n<svg onload=alert(1)>🌵 "
	call(remote, "share", clientToken, map[string]string{"text": text}, 200)
	data := call(local, "list", desk, nil, 200)
	if len(data.Clips) != 1 || data.Clips[0].Text != text {
		t.Fatal("text corrupted")
	}
	call(local, "delete", desk, map[string]string{"id": data.Clips[0].ID}, 200)
	if len(call(remote, "list", clientToken, nil, 200).Clips) != 0 {
		t.Fatal("delete")
	}
	call(remote, "share", clientToken, map[string]string{"text": "draft"}, 200)
	call(local, "clear", desk, nil, 200)
	if len(call(remote, "list", clientToken, nil, 200).Clips) != 0 {
		t.Fatal("clear")
	}
	call(remote, "logout", clientToken, nil, 200)
	call(remote, "list", clientToken, nil, 401)
	call(local, "password", desk, map[string]string{"password": firstPW, "next": secondPW}, 200)
	call(local, "list", desk, nil, 401)
	fresh := call(local, "login", "", map[string]string{"password": secondPW}, 200).Token
	call(local, "stop", fresh, nil, 200)
	if !stopped {
		t.Fatal("stop did not run")
	}
}

func TestOriginAndHost(t *testing.T) {
	h := restricted(netip.MustParsePrefix("127.0.0.1/32"), "127.0.0.1:8787", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	for _, c := range []struct{ host, origin string }{
		{"bad.example", "http://bad.example"}, {"127.0.0.1:8787", "https://bad.example"}, {"127.0.0.1:8787", ""}, {"127.0.0.1:8787", "null"},
	} {
		r := httptest.NewRequest("POST", "http://"+c.host+"/api/share", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Origin", c.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("allowed %v", c)
		}
	}
}

func TestExpiryAndCapacity(t *testing.T) {
	now := time.Now()
	var s clipboard
	for i := range 51 {
		s.add(string(rune(65+i)), now.Add(time.Duration(i)*time.Second))
	}
	if len(s.clips) != 50 || s.clips[0].Text != "s" || s.clips[49].Text != "B" {
		t.Fatal("wrong retention order")
	}
	s.expire(now.Add(30*time.Minute + time.Second))
	if len(s.clips) != 49 {
		t.Fatal("expiry boundary")
	}
	s.expire(now.Add(time.Hour))
	if len(s.clips) != 0 {
		t.Fatal("stale clips")
	}
}

func TestPage(t *testing.T) {
	s := &clipboard{}
	for _, path := range []string{"/", "/app.js", "/app.css", "/logo.svg"} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8787"+path, nil)
		w := httptest.NewRecorder()
		s.routes(true).ServeHTTP(w, r)
		if w.Code != 200 || w.Body.Len() < 10 {
			t.Fatalf("missing %s", path)
		}
	}
}

func TestWallClockDeadlines(t *testing.T) {
	now := time.Now()
	s := &clipboard{}
	s.add("temporary", now)
	if s.clips[0].Created != now.Round(0) {
		t.Fatal("clip retention can pause while PC sleeps")
	}
}
