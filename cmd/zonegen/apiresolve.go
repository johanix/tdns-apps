/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Finding the tdns-auth management API without being told a third time.
 *
 * On a host that runs tdns-auth, the connection details already exist twice:
 * once in the server's own config (tdns-auth.yaml, which declares the address
 * it listens on and the key it accepts) and usually again in tdns-cli.yaml,
 * which is a client config of exactly the shape this tool wants. Making the
 * operator paste them a third time into tdns-zonegen.yaml is busywork.
 *
 * So the details can come from any of three places, and the resolution is
 * always REPORTED rather than silent: this tool creates key material, and
 * quietly resolving to the wrong keystore is not a mistake that should be
 * possible to make by accident.
 *
 * A server config with no API key is reached over the server's local admin
 * socket instead (apisocket.go), at the path its apiserver.socket names.
 */

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// conventionalAuthServer is the name tdns-cli.sample.yaml gives the
// authoritative server. Note it is NOT "tdns-auth" -- matching on the word
// "auth" finds nothing in a stock config.
const conventionalAuthServer = "tdns-server"

// Standard locations, tried in order when nothing was specified. tdns-cli.yaml
// comes first: it is already a client config, so it needs no derivation and no
// guessing about listen addresses or trust anchors.
var defaultApiConfigs = []struct {
	path   string
	isAuth bool
}{
	{"/etc/tdns/tdns-cli.yaml", false},
	{"/etc/tdns/tdns-auth.yaml", true},
}

// ApiOptions carries the connection-related flags, which every generator that
// signs shares.
type ApiOptions struct {
	AuthFile   string // --tdns-auth: derive from the SERVER's config
	CliFile    string // --tdns-cli:  lift from a client config
	ServerName string // --apiserver: which entry, when a client config has several
}

// AddApiFlags registers the connection flags on a generator command.
func (o *ApiOptions) AddApiFlags(fs interface {
	StringVar(*string, string, string, string)
}) {
	fs.StringVar(&o.AuthFile, "tdns-auth", "",
		"derive the API connection from a tdns-auth server config")
	fs.StringVar(&o.CliFile, "tdns-cli", "",
		"take the API connection from a tdns-cli client config")
	fs.StringVar(&o.ServerName, "apiserver", "",
		"which apiservers: entry to use, when there are several")
}

// minimal views of the two foreign config files. Deliberately NOT parsed with
// KnownFields: these files are full of keys that are none of our business, and
// rejecting them would make this fail on every real config.
type tdnsCliView struct {
	ApiServers []cliServerView `yaml:"apiservers"`
}

// cliServerView is one apiservers: entry of a tdns-cli config. A newer
// tdns-cli config names a daemon by its config file (config-file:) and gives
// no baseurl: the CLI finds the daemon's socket through that file. This tool
// does not follow such an entry, but it says which file to pass instead.
type cliServerView struct {
	ApiServerConf `yaml:",inline"`
	DaemonConfig  string `yaml:"config-file"`
}

type tdnsAuthView struct {
	ApiServer struct {
		Addresses []string `yaml:"addresses"`
		ApiKey    string   `yaml:"apikey"`
		CertFile  string   `yaml:"certfile"`
		KeyFile   string   `yaml:"keyfile"`
		UseTLS    bool     `yaml:"usetls"`
		Socket    string   `yaml:"socket"`
	} `yaml:"apiserver"`
}

// ResolveApiServer returns the connection to use and a one-line description of
// where it came from, for printing. Precedence: an explicit flag, then this
// tool's own apiservers: block, then the standard locations.
func ResolveApiServer(c *Config, o ApiOptions) (ApiServerConf, string, error) {
	switch {
	case o.AuthFile != "" && o.CliFile != "":
		return ApiServerConf{}, "", fmt.Errorf(
			"--tdns-auth and --tdns-cli are alternatives; give one")

	case o.AuthFile != "":
		s, err := fromAuthConfig(o.AuthFile)
		return s, "derived from " + o.AuthFile, err

	case o.CliFile != "":
		s, err := fromCliConfig(o.CliFile, o.ServerName)
		return s, "from " + o.CliFile, err

	case len(c.ApiServers) > 0:
		const where = "the zonegen config"
		i, err := pickServer(c.ApiServers, o.ServerName, where)
		if err != nil {
			return ApiServerConf{}, "from " + where, err
		}
		if err := needBaseUrl(c.ApiServers[i], where, ""); err != nil {
			return ApiServerConf{}, "from " + where, err
		}
		return c.ApiServers[i], "from " + where, nil
	}

	for _, d := range defaultApiConfigs {
		if _, err := os.Stat(d.path); err != nil {
			continue
		}
		if d.isAuth {
			s, err := fromAuthConfig(d.path)
			return s, "derived from " + d.path + " (found automatically)", err
		}
		s, err := fromCliConfig(d.path, o.ServerName)
		return s, "from " + d.path + " (found automatically)", err
	}

	return ApiServerConf{}, "", fmt.Errorf(
		"no API connection: pass --tdns-auth or --tdns-cli, or declare apiservers: "+
			"in the zonegen config (looked for %s)",
		strings.Join([]string{defaultApiConfigs[0].path, defaultApiConfigs[1].path}, " and "))
}

func fromCliConfig(path, name string) (ApiServerConf, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ApiServerConf{}, fmt.Errorf("reading %s: %v", path, err)
	}
	var v tdnsCliView
	if err := yaml.Unmarshal(data, &v); err != nil {
		return ApiServerConf{}, fmt.Errorf("parsing %s: %v", path, err)
	}
	if len(v.ApiServers) == 0 {
		return ApiServerConf{}, fmt.Errorf("%s declares no apiservers:", path)
	}
	servers := make([]ApiServerConf, len(v.ApiServers))
	for i, e := range v.ApiServers {
		servers[i] = e.ApiServerConf
	}
	i, err := pickServer(servers, name, path)
	if err != nil {
		return ApiServerConf{}, err
	}
	if err := needBaseUrl(servers[i], path, v.ApiServers[i].DaemonConfig); err != nil {
		return ApiServerConf{}, err
	}
	return servers[i], nil
}

// pickServer resolves which entry to use, as an index into servers. With one
// entry there is nothing to decide; with several it takes the requested name,
// or the conventional one, and otherwise refuses -- listing what it saw,
// because guessing which server to create keys in is exactly the wrong thing
// to do quietly.
func pickServer(servers []ApiServerConf, name, where string) (int, error) {
	if name != "" {
		for i, s := range servers {
			if strings.EqualFold(s.Name, name) {
				return i, nil
			}
		}
		return -1, fmt.Errorf("%s has no apiservers: entry named %q (has %s)",
			where, name, strings.Join(serverNames(servers), ", "))
	}
	if len(servers) == 1 {
		return 0, nil
	}
	for i, s := range servers {
		if strings.EqualFold(s.Name, conventionalAuthServer) {
			return i, nil
		}
	}
	return -1, fmt.Errorf(
		"%s declares %d apiservers: and none is named %q; pass --apiserver with one of: %s",
		where, len(servers), conventionalAuthServer, strings.Join(serverNames(servers), ", "))
}

// needBaseUrl refuses an entry that gives no baseurl, which leaves nothing to
// connect to. Without this the API client is built on an empty URL and an
// empty CA file, and the tool exits on reading the CA instead of saying what
// is wrong. daemonConfig is the daemon config file the entry names instead
// (config-file:, in a newer tdns-cli config), if any: --tdns-auth with that
// file reaches the same daemon.
func needBaseUrl(s ApiServerConf, where, daemonConfig string) error {
	if s.BaseUrl != "" {
		return nil
	}
	if daemonConfig != "" {
		return fmt.Errorf("%s: apiservers: entry %q names its daemon by config-file "+
			"and has no baseurl, which this tool cannot follow; pass --tdns-auth %s",
			where, s.Name, daemonConfig)
	}
	return fmt.Errorf("%s: apiservers: entry %q has no baseurl", where, s.Name)
}

func serverNames(servers []ApiServerConf) []string {
	out := make([]string, 0, len(servers))
	for _, s := range servers {
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out
}

// fromAuthConfig derives a client connection from the SERVER's own config.
//
// With no apiserver.apikey the connection is the server's local admin socket
// (fromAuthSocket). A tdns-auth without API keys offers admin, which the
// keystore calls need, only on that socket. Everything below is about the API
// key connection over TCP.
//
// Three things need care. The listen address may be a wildcard, which is a fine
// thing to bind and a useless thing to dial, so an unspecified host becomes
// loopback.
//
// The scheme comes from usetls, NOT from whether certfile is set. tdns marks
// apiserver.certfile validate:"required", so a cert path is present even on a
// server that never offers TLS; keying off it would point https:// at a plain
// HTTP listener.
//
// usetls DEFAULTS TO TRUE when the key is absent. The daemon does this in
// decodeConfigMap, injecting the default into the raw map before decoding, so
// an omitted key and an explicit `usetls: true` decode identically. Reading the
// Go struct suggests the opposite -- UseTLS is a plain bool with no SetDefault,
// so its zero value is false -- and that is simply the wrong place to look. We
// unmarshal the auth config ourselves rather than running tdns's loader, so the
// same default has to be applied by hand here; without it an omitted key makes
// this dial HTTP at an HTTPS listener, which is the bug this function was fixed
// for, mirrored.
//
// And certfile is the server's own certificate, not a CA: it works as a trust
// anchor when the cert is self-signed (the common case for a lab), and not at
// all when it was issued by a CA -- which the server config does not name
// anywhere. That case needs rootcafile set explicitly.
func fromAuthConfig(path string) (ApiServerConf, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ApiServerConf{}, fmt.Errorf("reading %s: %v", path, err)
	}
	// Default applied BEFORE unmarshalling, matching decodeConfigMap: yaml
	// leaves absent keys untouched, so a pre-set true survives an omitted key
	// and is overwritten by an explicit false.
	v := tdnsAuthView{}
	v.ApiServer.UseTLS = true
	if err := yaml.Unmarshal(data, &v); err != nil {
		return ApiServerConf{}, fmt.Errorf("parsing %s: %v", path, err)
	}
	a := v.ApiServer
	if a.ApiKey == "" {
		return fromAuthSocket(path, a.Socket)
	}
	if len(a.Addresses) == 0 {
		return ApiServerConf{}, fmt.Errorf("%s: apiserver.addresses is empty, "+
			"so there is no address to connect to", path)
	}

	hostport, err := dialableAddress(a.Addresses[0])
	if err != nil {
		return ApiServerConf{}, fmt.Errorf("%s: apiserver.addresses[0]: %v", path, err)
	}
	scheme := "http"
	rootCA := ""
	if a.UseTLS {
		scheme = "https"
		// Self-signed is the lab case and this is then the right anchor. If the
		// cert came from a CA this will not verify, and the operator has to
		// name the CA -- which is not derivable from the server's config.
		rootCA = a.CertFile
	}
	return ApiServerConf{
		Name:       conventionalAuthServer,
		BaseUrl:    fmt.Sprintf("%s://%s/api/v1", scheme, hostport),
		ApiKey:     a.ApiKey,
		AuthMethod: "X-API-Key",
		RootCAFile: rootCA,
	}, nil
}

// fromAuthSocket is the connection to a server whose config (path) has no API
// key: its local admin socket, at the path apiserver.socket names.
//
// The path is NOT worked out when apiserver.socket is unset, although the
// daemon then serves a socket under a default name. That name is the daemon's
// rule, and a copy of it here would drift from it; a server that is to be
// reached this way names its socket in its config. "none" turns the socket
// off, which leaves no way in at all.
//
// Every request names the config the socket was found through, as an
// absolute path, because that is how the daemon compares it: a socket held by
// a daemon that runs some other config refuses the request instead of acting
// on it. This tool creates key material, so the keystore it writes to must be
// the one the operator named.
func fromAuthSocket(path, socket string) (ApiServerConf, error) {
	switch {
	case socket == "":
		return ApiServerConf{}, fmt.Errorf("%s: apiserver.apikey is not set, so the "+
			"server is reached over its local admin socket, but apiserver.socket is "+
			"not set either; set it to the socket's path", path)
	case strings.EqualFold(socket, "none"):
		return ApiServerConf{}, fmt.Errorf("%s: apiserver.apikey is not set and "+
			"apiserver.socket is \"none\", so there is no way to reach the keystore", path)
	case !filepath.IsAbs(socket):
		return ApiServerConf{}, fmt.Errorf("%s: apiserver.socket %q is not an absolute path",
			path, socket)
	case len(socket) > maxSocketPathLen:
		return ApiServerConf{}, fmt.Errorf("%s: apiserver.socket %q is %d bytes; the "+
			"server serves no socket on a path longer than %d", path, socket, len(socket),
			maxSocketPathLen)
	}
	cfg, err := filepath.Abs(path)
	if err != nil {
		return ApiServerConf{}, fmt.Errorf("%s: %v", path, err)
	}
	return ApiServerConf{
		Name:       conventionalAuthServer,
		BaseUrl:    socketURLPrefix + socket,
		ConfigFile: cfg,
	}, nil
}

// dialableAddress turns a listen address into one that can be connected to.
func dialableAddress(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("%q is not host:port: %v", addr, err)
	}
	if port == "" {
		return "", fmt.Errorf("%q has no port", addr)
	}
	// "", 0.0.0.0 and :: all mean "every interface" -- bindable, not dialable.
	// The replacement keeps the family: an IPv6 wildcard becomes ::1, not
	// 127.0.0.1, which would not reach a server bound IPv6-only.
	if ip := net.ParseIP(host); host == "" {
		host = "127.0.0.1"
	} else if ip != nil && ip.IsUnspecified() {
		if ip.To4() != nil {
			host = "127.0.0.1"
		} else {
			host = "::1"
		}
	}
	return net.JoinHostPort(host, port), nil
}
