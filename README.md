# Local Clipboard

A password-protected clipboard for sharing text and links between devices on the same local network. One Linux computer hosts the server. Other devices connect through a browser. No cloud account or browser extension is needed.

## Quick start

On a Linux computer connected to trusted Wi-Fi, install Go 1.24 or later and run these commands from the project folder.

```sh
go build -o clipboard .
./clipboard
```

1. Open [the desktop page](http://127.0.0.1:8787/) on the host computer. Set a unique password of at least 14 characters. It stays the same across restarts until you choose **Change password**.
2. Select **Connect another device** and open the displayed HTTPS address on the other device.
3. Before entering the password, verify the certificate. With the default temporary certificate, compare the full SHA-256 fingerprint in your browser’s certificate viewer with the one on the host computer. If you cannot verify it, stop and use a trusted certificate.
4. Sign in, paste text, and click **Share** or press **Ctrl+Enter**. The history updates automatically. Click **Copy** on the receiving device.

To finish, click **Stop server** on the host or press **Ctrl+C** in its terminal. Start it again with `./clipboard`.

## Security and privacy

- The server listens on the host’s Wi-Fi adapter and restricts network clients to its private IPv4 subnet. Other devices on that subnet can reach the sign-in page. Keep the password private and avoid port forwarding or tunnels.
- Wi-Fi connections use TLS 1.3. The host’s HTTP page is available only on loopback. The app stores a salted Argon2id password hash locally and limits failed sign-in attempts.
- History lives in memory and holds up to 50 clips of 16 KiB each. Clips expire after 30 minutes. Stopping the server or changing the password clears history and ends all sessions.
- The app shares only text you submit. It never reads your system clipboard automatically or opens shared links. Clearing history leaves copies already saved on other devices intact.

## Connection options

The default certificate is valid for 24 hours. Each restart generates a new certificate and fingerprint. To use a trusted certificate for the host’s Wi-Fi address, run the following command.

```sh
./clipboard --cert /path/to/cert.pem --key /path/to/key.pem
```

For a certificate issued to a local DNS name, add `--name` followed by the hostname that resolves to the host’s Wi-Fi address.

| Command | Purpose |
| --- | --- |
| `./clipboard --test` | Check connectivity for up to 10 minutes without loading passwords or clips. |
| `./clipboard --desktop-only` | Use the clipboard on the host alone, with network sharing disabled. |

## Tests

Run `go test -race ./...` and `go vet ./...` to check the server. For the optional browser test, build the executable, stop any running instance, then run `node tests/browser.cjs` with Playwright and Chromium installed.
