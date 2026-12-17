package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const firstPW = "oatmeal planets 6821"
const secondPW = "piano lime avocado 45"

func TestPasswordLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "password")
	a, err := loadAuth(path)
	if err != nil || a.configured() {
		t.Fatal("new server must be unconfigured", err)
	}
	if a.setPassword("", "tiny") != 400 || a.setPassword("", firstPW) != 200 {
		t.Fatal("setup")
	}
	data, err := os.ReadFile(path)
	info, _ := os.Stat(path)
	if err != nil || bytes.Contains(data, []byte(firstPW)) || info.Mode().Perm() != 0600 {
		t.Fatal("insecure password storage")
	}
	b, err := loadAuth(path)
	if err != nil || !b.configured() {
		t.Fatal("password did not persist", err)
	}
	now := time.Now()
	tok, status := b.login("a", firstPW, now)
	if tok == "" || status != 200 || !b.valid("a", tok, now) || b.valid("b", tok, now) {
		t.Fatal("incorrect session binding")
	}
	if b.setPassword("", secondPW) != 401 || b.setPassword(firstPW, secondPW) != 200 || b.valid("a", tok, now) {
		t.Fatal("rotation")
	}
	c, err := loadAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, s := c.login("a", firstPW, now); s != 401 {
		t.Fatal("old password still valid")
	}
	tok, status = c.login("a", secondPW, now)
	if status != 200 || c.valid("a", tok, now.Add(sessionTTL)) {
		t.Fatal("expiration")
	}
	if err := os.WriteFile(path, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAuth(path); err == nil {
		t.Fatal("broken file must not enable setup")
	}
}
func TestLoginLimit(t *testing.T) {
	a, _ := loadAuth(filepath.Join(t.TempDir(), "password"))
	a.setPassword("", firstPW)
	now := time.Now()
	for range 5 {
		if _, s := a.login("a", "bad", now); s != 401 {
			t.Fatal(s)
		}
	}
	if _, s := a.login("a", firstPW, now); s != 429 {
		t.Fatal(s)
	}
	if _, s := a.login("a", firstPW, now.Add(time.Minute)); s != 200 {
		t.Fatal(s)
	}
}
