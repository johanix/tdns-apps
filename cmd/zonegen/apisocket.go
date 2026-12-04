/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Reaching tdns-auth over its local admin socket.
 *
 * A tdns-auth with no API keys has two ways into its management API: TCP, for
 * a client certificate listed in its access file, and a unix socket, whose
 * file permissions are the authentication. Whoever can open the socket is
 * admin, and admin is what the keystore calls need. Over TCP admin is not
 * offered at all, so the socket is the way in for this tool: no key, no
 * certificate, only the right to open the file (root, as a rule).
 *
 * The wire protocol is the same HTTP API, so the keystore call that the API
 * key path uses is reused as it is. Only the transport differs.
 */

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// socketURLPrefix marks a base URL that names a local admin socket rather
// than an HTTP server: unix:///path/to/socket. It is the form tdns's own
// client uses for the socket, so a client config entry that names a socket
// this way works here too.
const socketURLPrefix = "unix://"

// socketBaseUrl is the URL the API client builds its requests on. Every
// request is dialled to the socket whatever the host says, so the host is a
// placeholder.
const socketBaseUrl = "http://localhost/api/v1"

// maxSocketPathLen is the longest apiserver.socket the daemon serves: it
// keeps the path inside the smallest sun_path in use (104 bytes on the BSDs
// and macOS). The daemon serves no socket on a longer path, so there is
// nothing to dial there.
const maxSocketPathLen = 100

// configFileHeader names the config file the client expects the daemon on
// the socket to run. A daemon that runs another config refuses the request
// before acting on it (412). A daemon that predates the header ignores it.
const configFileHeader = "X-Tdns-Config-File"

// maxRefusalBody is how much of a refusal's text is kept for the error.
const maxRefusalBody = 4096

// socketRequestTimeout bounds the wait for the daemon's answer to a request
// on the socket. A daemon that accepts the connection and never answers would
// otherwise hold this tool, and the boot script that runs it, for good. Each
// keystore call is one key or one listing, so this is far longer than any
// should take. A var so that a test can shorten it.
//
// It is the transport's wait for the response headers, not a timeout on the
// whole client: the transport hands its error to socketTransport, which can
// then say which socket did not answer. A client timeout sometimes replaces
// the error with its own, which names only the placeholder URL.
var socketRequestTimeout = 2 * time.Minute

// newSocketClient is an API client that sends every request to the local
// admin socket at sock, with no credential. When configFile is set, every
// request names it (configFileHeader), so a socket that is held by a daemon
// running some other config cannot be handed this tool's keys.
func newSocketClient(name, sock, configFile string) *tdns.ApiClient {
	base := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		ResponseHeaderTimeout: socketRequestTimeout,
	}
	return &tdns.ApiClient{
		Name:       name,
		BaseUrl:    socketBaseUrl,
		AuthMethod: "none",
		Client: &http.Client{
			Transport: socketTransport{base: base, sock: sock, configFile: configFile},
		},
	}
}

// socketTransport adds the config file header to each request, and turns a
// plain-text refusal into an error that carries the daemon's own text.
//
// The second part bends the RoundTripper rule that every response is handed
// back. This transport serves only the keystore client, and the keystore call
// it shares with the API key path (cli.SendKeystoreCmd) reads every body as
// JSON and drops the status. A refusal (a 412 for another daemon's config, a
// 403) is plain text, so without this it would read as a JSON syntax error,
// and the reason the daemon gave would be lost. A JSON body, whatever its
// status, is handed back: that is the keystore's own answer. So is a
// redirect (3xx), which is not a refusal: the client follows it, and the
// request it sends there comes back through here.
type socketTransport struct {
	base       http.RoundTripper
	sock       string
	configFile string
}

func (t socketTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.configFile != "" {
		r = r.Clone(r.Context())
		r.Header.Set(configFileHeader, t.configFile)
	}
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		// A dial error names the socket already. Any other error (no answer
		// in time, the connection dropped) is reported against the URL, whose
		// host is a placeholder, so say which socket it was.
		var oe *net.OpError
		if errors.As(err, &oe) && oe.Op == "dial" {
			return nil, err
		}
		return nil, fmt.Errorf("no answer from the daemon on %s: %w", t.sock, err)
	}
	if resp.StatusCode < 400 {
		return resp, nil
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt == "application/json" {
		return resp, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRefusalBody))
	msg := strings.Join(strings.Fields(string(body)), " ")
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	return nil, fmt.Errorf("the daemon on %s refused the request (HTTP %d): %s",
		t.sock, resp.StatusCode, msg)
}
