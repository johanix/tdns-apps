/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"

	"gopkg.in/yaml.v3"
)

// Config is the config file. See tdns-dogweb.sample.yaml.
type Config struct {
	Listen           string   `yaml:"listen"`
	PublicURL        string   `yaml:"publicurl"`
	TrustedProxies   []string `yaml:"trustedproxies"`
	Contact          string   `yaml:"contact"`
	LogFile          string   `yaml:"logfile"`
	PrivateAddresses bool     `yaml:"privateaddresses"`
	Ports            []uint16 `yaml:"ports"`

	// Buttons are links to other sites, by what they say.
	Buttons map[string]string `yaml:"buttons"`

	Limits Limits `yaml:"limits"`

	origin  string // of PublicURL
	proxies []netip.Prefix
}

type Limits struct {
	Rate      float64 `yaml:"rate"`      // commands a second from a client
	Burst     float64 `yaml:"burst"`     // commands at once from a client
	Running   int     `yaml:"running"`   // running at the same time for a client
	PerServer float64 `yaml:"perserver"` // commands a second to a DNS server
	Total     int     `yaml:"total"`     // running at the same time
	Seconds   int     `yaml:"seconds"`   // for one command
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := parseConfig(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func parseConfig(b []byte) (*Config, error) {
	c := &Config{
		Listen: "127.0.0.1:8096",
		Ports:  []uint16{53, 443, 853},
		Limits: Limits{Rate: 1, Burst: 20, Running: 3, PerServer: 10, Total: 50, Seconds: 20},
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, err
	}
	u, err := url.Parse(c.PublicURL)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" || u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("publicurl %q is not the URL of a site, such as https://dog.example.net", c.PublicURL)
	}
	c.origin = u.Scheme + "://" + u.Host
	if c.Contact == "" {
		return nil, errors.New("contact is missing: the page shows where to complain")
	}
	for _, s := range c.TrustedProxies {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("trustedproxies: %q is not an address or a prefix", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		c.proxies = append(c.proxies, p)
	}
	for name, link := range c.Buttons {
		if u, err := url.Parse(link); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			return nil, fmt.Errorf("buttons: %q is not a URL, for %s", link, name)
		}
	}
	l := c.Limits
	if l.Rate <= 0 || l.Burst < 1 || l.Running < 1 || l.PerServer < 1 || l.Total < 1 || l.Seconds < 1 || l.Seconds > 60 {
		return nil, errors.New("limits: each must be at least 1 (rate may be a fraction), and seconds at most 60")
	}
	return c, nil
}
