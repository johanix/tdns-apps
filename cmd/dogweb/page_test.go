/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/dog"
)

// The logic of the page, in static/question.js, against dog's own options and
// rules.
func TestPageScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	b, err := json.Marshal(newSetup(&Config{}))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), node, "--test", "jstest/question.test.mjs")
	cmd.Env = append(os.Environ(), "DOGWEB_SETUP="+string(b))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestParse(t *testing.T) {
	s, _ := testServer(t, "")
	parse := func(line string) (int, parsed) {
		body, _ := json.Marshal(map[string]string{"command": line})
		r := httptest.NewRequest("POST", "/parse", strings.NewReader(string(body)))
		r.Header.Set("Origin", site)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		var p parsed
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		return w.Code, p
	}
	code, p := parse("dig @https://dns.example:8443/me example.com mx +do +pin=AAAA -4 --short")
	if code != 200 || p.Refused != "" || p.Server != "dns.example" || p.Port != "8443" || p.Path != "/me" || p.Transport != "DoH" ||
		!slices.Equal(p.Names, []string{"example.com"}) || p.Type != "MX" || !p.IPv4Only ||
		!slices.Equal(p.Options, []dog.GivenOption{{Name: "+dnssec"}, {Name: "+pin", Value: "AAAA"}, {Name: "+short"}}) {
		t.Errorf("%d %+v", code, p)
	}
	if code, p := parse("example.com AXFR"); code != 200 || p.Refused == "" {
		t.Errorf("a zone transfer: %d %+v", code, p)
	}
	if code, _ := parse("example.com +nosuchoption"); code != 400 {
		t.Errorf("an unknown option: %d", code)
	}
	r := httptest.NewRequest("POST", "/parse", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	if s.handler().ServeHTTP(w, r); w.Code != 403 {
		t.Errorf("from another site: %d", w.Code)
	}
}

// The page offers what dogweb allows, and the config's buttons cannot break out
// of the script element they are in.
func TestSetup(t *testing.T) {
	s, _ := testServer(t, "buttons: { stats: \"https://stats.example.net/?</script><b>\" }\n")
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	m := regexp.MustCompile(`(?s)<script id="setup" type="application/json">(.*?)</script>`).FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatal("the page has no setup")
	}
	var st setup
	if err := json.Unmarshal([]byte(m[1]), &st); err != nil {
		t.Fatalf("%v in %.200s", err, m[1])
	}
	if len(st.Options) != len(allowedOptions) || len(st.Rules) != len(dog.Rules)+len(ownRules) ||
		!slices.Contains(st.Types, "DSYNC") || slices.Contains(st.Types, "AXFR") ||
		st.Buttons["stats"] != "https://stats.example.net/?</script><b>" {
		t.Errorf("%d options, %d rules, buttons %v", len(st.Options), len(st.Rules), st.Buttons)
	}
	if _, err := parseConfig([]byte("publicurl: https://a.example\ncontact: a\nbuttons: { x: \"javascript://a/%0aalert(1)\" }")); err == nil {
		t.Error("a button that is a script is let through")
	}
}
