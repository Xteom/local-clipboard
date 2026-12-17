package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const desktopHost = "127.0.0.1:8787"
const wifiPort = 8443

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func newServer(handler http.Handler) *http.Server {
	return &http.Server{Handler: handler, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 8 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192,
		ErrorLog: log.New(io.Discard, "", 0)}
}

func openClipboard() (*clipboard, error) {
	config, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(config, "local-clipboard")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("expected a private directory at %s (mode 0700)", dir)
	}
	a, err := loadAuth(filepath.Join(dir, "password"))
	if err != nil {
		return nil, err
	}
	return &clipboard{auth: a}, nil
}

func run() error {
	test := flag.Bool("test", false, "run the 10-minute connection test without accessing any clipboard data")
	local := flag.Bool("desktop-only", false, "listen only on the desktop, without Wi-Fi sharing")
	certFile := flag.String("cert", "", "PEM certificate chain")
	keyFile := flag.String("key", "", "PEM private key")
	name := flag.String("name", "", "local DNS name on a provided certificate")
	flag.Parse()
	*name = strings.ToLower(*name)
	if flag.NArg() != 0 || (*local && (*test || *certFile != "" || *keyFile != "" || *name != "")) {
		return errors.New("invalid option combination; see --help")
	}
	if strings.ContainsAny(*name, "/\\:@?#% \t\r\n") {
		return errors.New("invalid host name")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errs := make(chan error, 2)
	var network wifi
	var desktop, lan net.Listener
	var s *clipboard
	var err error
	if !*test {
		desktop, err = net.Listen("tcp4", desktopHost)
		if err != nil {
			return fmt.Errorf("desktop listener: %w", err)
		}
		defer desktop.Close()
		s, err = openClipboard()
		if err != nil {
			return err
		}
		s.stop = stop
	}
	if !*local {
		network, err = findWifi()
		if err != nil {
			return err
		}
		cert, err := loadCert(network.prefix.Addr(), *name, *certFile, *keyFile)
		if err != nil {
			return err
		}
		lan, err = network.listen(wifiPort)
		if err != nil {
			return err
		}
		defer lan.Close()
		host := lan.Addr().String()
		if *name != "" {
			host = net.JoinHostPort(*name, "8443")
		}
		settings := tlsSettings(cert)
		var handler http.Handler
		if *test {
			var once sync.Once
			settings.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
				once.Do(func() { fmt.Println("A TLS connection reached the test server.") })
				return nil, nil
			}
			handler = probe()
			fmt.Printf("Connection test only (10 minutes)  https://%s/\n", host)
		} else {
			s.address = "https://" + host + "/"
			s.fingerprint = fmt.Sprintf("%X", sha256.Sum256(cert.Certificate[0]))
			s.temporary = *certFile == ""
			handler = s.routes(false)
			fmt.Println("Wi-Fi     ", s.address)
			if s.temporary {
				fmt.Println("Temporary certificate. Verify its SHA-256 fingerprint from this computer before use.")
			}
		}
		srv := newServer(restricted(network.prefix, host, handler))
		defer srv.Close()
		limited := &localListener{lan, network.prefix, make(chan struct{}, 32)}
		go func() { errs <- srv.Serve(tls.NewListener(limited, settings)) }()
	}
	if !*test {
		prefix := netip.MustParsePrefix("127.0.0.1/32")
		srv := newServer(restricted(prefix, desktopHost, s.routes(true)))
		defer srv.Close()
		fmt.Println("Desktop    http://" + desktopHost + "/")
		if !s.auth.configured() {
			fmt.Println("Set your password on the desktop page first.")
		}
		go func() { errs <- srv.Serve(&localListener{desktop, prefix, make(chan struct{}, 32)}) }()
	}
	fmt.Println("Press Ctrl+C to stop.")
	start := time.Now().Round(0)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errs:
			return err
		case now := <-ticker.C:
			if *test && now.Sub(start) >= 10*time.Minute {
				return nil
			}
			if !*local {
				if current, err := findWifi(); err != nil || current != network {
					return errors.New("Wi-Fi connection changed; clipboard stopped")
				}
			}
			if !*test {
				s.expire(now)
			}
		}
	}
}
