package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNetworkProbe(t *testing.T) {
	h := restricted(netip.MustParsePrefix("192.168.1.10/24"), "192.168.1.10:8443", probe())
	for _, c := range []struct {
		addr, method, path string
		want               int
	}{
		{"192.168.1.50", "GET", "/", 200}, {"192.168.1.50", "POST", "/", 405},
		{"192.168.1.50", "GET", "/clipboard", 404}, {"192.168.2.2", "GET", "/", 403},
		{"8.8.8.8", "GET", "/", 403},
	} {
		r := httptest.NewRequest(c.method, "https://192.168.1.10:8443"+c.path, nil)
		r.Header.Set("Origin", "https://192.168.1.10:8443")
		r.RemoteAddr = c.addr + ":40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want || (w.Code == 200 && !strings.Contains(w.Body.String(), "Connected")) {
			t.Fatalf("%v: %v %s", c, w.Code, w.Body.String())
		}
	}
}

func TestCertificate(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.10")
	cert, err := loadCert(ip, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || leaf.VerifyHostname(ip.String()) != nil || leaf.IsCA {
		t.Fatal("bad identity")
	}
	if tlsSettings(cert).MinVersion != tls.VersionTLS13 {
		t.Fatal("expected TLS 1.3")
	}
	if _, err := loadCert(ip, "", "no-key", ""); err == nil {
		t.Fatal("missing key")
	}
	if _, err := loadCert(ip, "any.example", "", ""); err == nil {
		t.Fatal("untrusted hostname")
	}
}

func TestTLSOnly(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	cert, err := temporaryCert(ip)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(restricted(netip.PrefixFrom(ip, 32), l.Addr().String(), probe()))
	defer srv.Close()
	go srv.Serve(tls.NewListener(l, tlsSettings(cert)))
	roots := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	roots.AddCert(leaf)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	defer client.CloseIdleConnections()
	result, err := client.Get("https://" + l.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	result.Body.Close()
	if result.StatusCode != 200 || result.TLS.Version != tls.VersionTLS13 {
		t.Fatal("invalid HTTPS response")
	}
	res, err := client.Get("http://" + l.Addr().String() + "/")
	if err == nil {
		res.Body.Close()
		if res.StatusCode == 200 {
			t.Fatal("plaintext accepted")
		}
	}
}

func TestProvidedCertificate(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.10")
	cert, err := temporaryCert(ip)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	encoded, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	crt, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded}), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCert(ip, "", crt, key); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCert(ip, "wrong.example", crt, key); err == nil {
		t.Fatal("accepted mismatched identity")
	}
}
