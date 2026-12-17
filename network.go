package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

type wifi struct {
	name    string
	prefix  netip.Prefix
	changes string
}

func findWifi() (wifi, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return wifi{}, err
	}
	var active []wifi
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		dir := "/sys/class/net/" + i.Name + "/"
		if _, err := os.Stat(dir + "wireless"); err != nil {
			continue
		}
		changes, err := os.ReadFile(dir + "carrier_changes")
		if err != nil {
			return wifi{}, err
		}
		addrs, err := i.Addrs()
		if err != nil {
			return wifi{}, err
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && p.Addr().Is4() && p.Addr().IsPrivate() && p.Bits() >= 8 {
				active = append(active, wifi{i.Name, p, string(changes)})
			}
		}
	}
	if len(active) != 1 {
		return wifi{}, errors.New("connect to one trusted Wi-Fi network with a private IPv4 address")
	}
	return active[0], nil
}

func (w wifi) listen(port int) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		if err := c.Control(func(fd uintptr) { bindErr = syscall.BindToDevice(int(fd), w.name) }); err != nil {
			return err
		}
		return bindErr
	}}
	return lc.Listen(context.Background(), "tcp4", netip.AddrPortFrom(w.prefix.Addr(), uint16(port)).String())
}

func restricted(prefix netip.Prefix, host string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "clipboard-read=(), camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !prefix.Contains(peer.Addr()) || (!peer.Addr().IsPrivate() && !peer.Addr().IsLoopback()) || r.Host != host {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		scheme := "http://"
		if r.TLS != nil {
			scheme = "https://"
		}
		if r.Method != "GET" && r.Method != "HEAD" && (r.Header.Get("Origin") != scheme+host || len(r.Header.Values("Origin")) != 1) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func temporaryCert(ip netip.Addr) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Local Clipboard"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), IPAddresses: []net.IP{ip.AsSlice()},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func probe() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "Connected to Local Clipboard. This is a connection test only. You can close this tab.")
	})
	return mux
}

func tlsSettings(cert tls.Certificate) *tls.Config {
	fmt.Printf("Certificate SHA-256  %X\n", sha256.Sum256(cert.Certificate[0]))
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
}

func loadCert(ip netip.Addr, name, certFile, keyFile string) (tls.Certificate, error) {
	if certFile == "" && keyFile == "" && name == "" {
		return temporaryCert(ip)
	}
	if certFile == "" || keyFile == "" {
		return tls.Certificate{}, errors.New("supply both --cert and --key for a trusted certificate")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	if name == "" {
		name = ip.String()
	}
	if err := leaf.VerifyHostname(name); err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, errors.New("certificate is outside its validity period")
	}
	return cert, nil
}

// Drop nonlocal sources before the TLS handshake and cap open connections.
type localListener struct {
	net.Listener
	prefix netip.Prefix
	slots  chan struct{}
}

func (l *localListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		addr := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		if l.prefix.Contains(addr) && (addr.IsPrivate() || addr.IsLoopback()) {
			select {
			case l.slots <- struct{}{}:
				return &limitedConn{Conn: c, release: sync.OnceFunc(func() { <-l.slots })}, nil
			default:
			}
		}
		c.Close()
	}
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}
