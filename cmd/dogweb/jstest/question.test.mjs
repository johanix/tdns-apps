// Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
//
// Run by "go test", with the options and rules the page gets in DOGWEB_SETUP.
// The cases for the names are those of dogPhone's NameBookTests.swift.

import { test } from "node:test";
import { deepEqual, equal, ok } from "node:assert/strict";
import * as Q from "../static/question.js";

const { options, rules } = JSON.parse(process.env.DOGWEB_SETUP);
const order = options.map((o) => o.name);
const day = 86400e3;

function question(change = {}) {
  const { server, set = [], ...rest } = change;
  const q = { ...Q.newQuestion(), name: "www.example.net", ...rest };
  if (server) q.server = Q.readServer(server).server;
  for (const o of set) Q.set(q, ...o.split("="));
  return q;
}
const line = (change) => Q.command(question(change), rules, order);
const full = (book, typed, now) => book.suggestions(typed, now).map((s) => s.full);

test("the command", () => {
  for (const [change, want] of [
    [{}, "dog www.example.net."],
    [{ type: "MX", transport: "dot", set: ["+oots", "+dnssec"] }, "dog www.example.net. MX +discover=dot +dnssec +oots"],
    [{ transport: "h3", set: ["+privacy=opportunistic"] }, "dog www.example.net. +discover=h3 +privacy=opportunistic"],
    [{ set: ["+sigchase", "+algchase"] }, "dog www.example.net. +sigchase +algchase"],
    [{ name: "192.0.2.1", type: "PTR" }, "dog -x 192.0.2.1"],
    [{ name: "2001:db8::1", type: "TXT" }, "dog -x 2001:db8::1 TXT"],
    [{ name: "", transport: "auto", server: "192.0.2.53" }, "dog @192.0.2.53 +discover"],
    [{ name: "", transport: "dot", server: "192.0.2.53", set: ["+showpin"] }, "dog @192.0.2.53 +dot +showpin"],
    [{ transport: "doh", server: "https://[2001:db8::53]:8443/me" }, "dog @https://[2001:db8::53]:8443/me www.example.net. +doh"],
    [{ transport: "doh", server: "https://[2001:db8::53]/me" }, "dog @https://[2001:db8::53]/me www.example.net. +doh"],
    [{ server: "ns.example:5353" }, "dog @ns.example:5353 www.example.net."],
    [{ family: "-6", verbose: true }, "dog www.example.net. -6 -v"],
    [{ name: "" }, null],
    [{ name: "a b" }, null],
  ]) equal(line(change), want);
});

test("a server is asked for its transports first, unless dog cannot or is told not to", () => {
  const server = "192.0.2.53:5353";
  equal(line({ server, transport: "doq" }), "dog @192.0.2.53:5353 www.example.net. +discover=doq");
  equal(line({ server, transport: "doq", direct: true }), "dog @192.0.2.53:5353 www.example.net. +doq");
  equal(line({ transport: "dot", set: ["+sigchase"] }), "dog www.example.net. +dot +sigchase");
  equal(line({ transport: "dot", server: "ns.example", set: ["+tlsa"] }), "dog @ns.example www.example.net. +discover=dot +tlsa");
  equal(line({ transport: "dot", server: "ns.example", set: ["+pin=abc"] }), "dog @ns.example www.example.net. +dot +pin=abc");
});

test("servers", () => {
  for (const [text, server, transport] of [
    ["9.9.9.9", { host: "9.9.9.9", port: "", path: "" }],
    ["@dns.example", { host: "dns.example", port: "", path: "" }],
    ["2620:fe::fe", { host: "2620:fe::fe", port: "", path: "" }],
    ["[2620:fe::fe]:853", { host: "2620:fe::fe", port: "853", path: "" }],
    ["tls://dns.example:8853", { host: "dns.example", port: "8853", path: "" }, "dot"],
    ["https://dns.example/dns-query", { host: "dns.example", port: "", path: "" }, "doh"],
    ["https://dns.example/me", { host: "dns.example", port: "", path: "/me" }, "doh"],
    ["", null],
  ]) {
    const read = Q.readServer(text);
    deepEqual(read.server, server, text);
    equal(read.transport, transport, text);
    deepEqual(Q.readServer(Q.writeServer(server)).server, server, "back again: " + text);
  }
});

test("another server does not get the pin of the one before", () => {
  const q = question({ server: "a.example", set: ["+pin=abc", "+dnssec"] });
  Q.setServer(q, Q.readServer("a.example:8853").server);
  ok(Q.get(q, "+pin"));
  Q.setServer(q, Q.readServer("b.example").server);
  deepEqual(q.options, [{ name: "+dnssec" }]);
});

test("a discovered transport is asked directly, and what was verified stays so", () => {
  const use = (change, e) => {
    const q = question(change);
    Q.useEndpoint(q, { address: "192.0.2.53", http: undefined, ...e });
    equal(Q.problem(q, rules), null);
    return Q.command(q, rules, order);
  };
  const auto = { transport: "auto", server: "dns.example" };
  equal(use(auto, { transport: "dot", port: 853, pin: "abc" }), "dog @192.0.2.53 www.example.net. +dot +pin=abc");
  equal(use(auto, { transport: "doq", port: 8853 }), "dog @192.0.2.53:8853 www.example.net. +doq");
  equal(use(auto, { transport: "udp", port: 53 }), "dog @192.0.2.53 www.example.net.");
  equal(use(auto, { transport: "doh", port: 443, path: "/me", address: "2001:db8::53" }), "dog @https://[2001:db8::53]/me www.example.net. +doh");
  equal(use(auto, { transport: "doh", port: 443, path: "/dns-query", http: ["h2", "h3"] }), "dog @192.0.2.53 www.example.net. +doh");
  equal(use({ ...auto, transport: "h3" }, { transport: "doh", port: 443, path: "/dns-query", http: ["h2", "h3"] }), "dog @192.0.2.53 www.example.net. +h3");
  // The pin is of this certificate, and not of the one before.
  equal(use({ ...auto, set: ["+tlsa", "+dnssec"] }, { transport: "dot", port: 853, pin: "new" }), "dog @192.0.2.53 www.example.net. +dot +dnssec +pin=new");
  equal(use({ transport: "dot", server: "192.0.2.53", set: ["+pin=old"] }, { transport: "dot", port: 853 }), "dog @192.0.2.53 www.example.net. +dot");
});

test("names", () => {
  for (const [typed, want] of [
    ["räksmörgås.se", "xn--rksmrgs-5wao1o.se."], ["räksmörgås.se.", "xn--rksmrgs-5wao1o.se."], ["example.net.", "example.net."],
    ["mx", "mx."], [".", "."], ["_443._tcp.example.net", "_443._tcp.example.net."],
    ["", null], ["a..b", null], ["a b.net", null], ["+do", null], ["@example.net", null], ["-x", null], ["https://example.net", null],
    ["a".repeat(64) + ".net", null], ["ä.net/x", null],
  ]) equal(Q.ascii(typed), want, typed);
  for (const s of ["192.0.2", "192.0.2.256", "a:b", "example.net", ""]) equal(Q.isAddress(s), false, s);
  for (const s of ["192.0.2.1", "::", "2001:db8::1", "::ffff:192.0.2.1"]) equal(Q.isAddress(s), true, s);
});

test("problems, and that the fix is one", () => {
  for (const [change, blocks, fix] of [
    [{}, null],
    [{ transport: "auto", set: ["+sigchase"] }, true, "Use DoT"],
    [{ transport: "auto", server: "ns.example", set: ["+pin=abc"] }, true, "Use DoT"],
    [{ transport: "auto", server: "ns.example", set: ["+tlsa"] }, null],
    [{ transport: "udp", server: "ns.example", set: ["+pin=abc"] }, true, "Use DoT"],
    [{ transport: "tcp", server: "ns.example", set: ["+tlsa"] }, true, "Use DoT"],
    [{ transport: "auto", server: "ns.example", set: ["+tlsa", "+ddrstrict"] }, true, "Leave out +ddrstrict"],
    [{ transport: "dot", server: "ns.example", set: ["+tlsa", "+sigchase", "+algchase"] }, true, "Leave out +sigchase"],
    [{ transport: "udp", set: ["+privacy"] }, false, "Use DoT"],
    [{ transport: "dot", set: ["+privacy"] }, null],
    [{ transport: "udp", set: ["+privacy=opportunistic"] }, null],
    [{ transport: "dot", server: "192.0.2.53", set: ["+tlsa"] }, true, undefined],
  ]) {
    const what = JSON.stringify(change);
    const p = Q.problem(question(change), rules);
    equal(p?.blocks ?? null, blocks, what);
    if (p) equal(p.fix?.label, fix, what);
    if (p?.fix) equal(Q.problem(p.fix.question, rules), null, "fixed: " + what);
  }
});

const parsed = (p) => ({ names: [], reverse: [], type: "", server: "", port: "", path: "", transport: "Do53", options: [], ...p });

test("a parsed command sets the controls", () => {
  const command = (p) => Q.command(Q.fromParsed(parsed(p)), rules, order);
  equal(command({ names: ["example.com"], transport: "DoT", options: [{ name: "+dot" }, { name: "+dnssec" }] }), "dog example.com. +dot +dnssec");
  equal(command({ names: ["example.com"], options: [{ name: "+discover", value: "h3" }] }), "dog example.com. +discover=h3");
  equal(command({ server: "9.9.9.9", options: [{ name: "+discover", value: "list" }] }), "dog @9.9.9.9 +discover");
  equal(command({ names: ["example.com"], transport: "DoH", options: [{ name: "+doh" }, { name: "+h3" }] }), "dog example.com. +h3");
  equal(command({ reverse: ["192.0.2.1"], ipv4Only: true, options: [{ name: "+retry", value: "2" }] }), "dog -x 192.0.2.1 +tries=3 -4");
  equal(command({ names: ["example.com"], transport: "DoQ", server: "ns.example", options: [{ name: "+doq" }, { name: "+pin", value: "a" }, { name: "+pin", value: "b" }] }),
    "dog @ns.example example.com. +doq +pin=a +pin=b");
  equal(command({ names: ["example.com"], options: [{ name: "+norecurse" }, { name: "+recurse" }, { name: "+privacy", value: "none" }] }), "dog example.com.");
});

test("the zone completes a new name", () => {
  const book = new Q.NameBook();
  book.learn("foobar.example.net", "example.net.", true);
  deepEqual(full(book, "barfoo.ex"), ["barfoo.example.net"]);
  deepEqual(full(book, "barfoo."), ["barfoo.example.net"]);
  deepEqual(full(book, "foo"), ["foobar.example.net"]);
  for (const typed of ["barfoo.example.net", "", "foobar.example.net.", "new.example.net."]) deepEqual(full(book, typed), [], typed);
  equal(book.suggestions("barfoo.")[0].completes, false);
});

test("the one used most comes first", () => {
  const book = new Q.NameBook(), now = Date.now();
  book.learn("www.example.org", "example.org.", true, now);
  for (let i = 0; i < 3; i++) book.learn("www.example.net", "example.net.", true, now);
  deepEqual(full(book, "a.ex", now), ["a.example.net", "a.example.org"]);
  // A zone counts twice.
  book.learn("ab.other.example", "other.example.", true, now);
  book.learn("aa.example", "aa.example.", true, now);
  deepEqual(full(book, "a", now), ["aa.example", "ab.other.example"]);
  // Long ago counts for less.
  book.learn("www.example.org", "example.org.", true, now + 90 * day);
  equal(full(book, "a.ex", now + 90 * day)[0], "a.example.org");
});

test("what is not learned", () => {
  let book = new Q.NameBook();
  book.learn("tpyo.example.net", "example.net.", false);
  deepEqual(book.entries.map((e) => e.name), ["example.net"]);
  book = new Q.NameBook();
  book.learn("exmaple.net", "net.", false);
  book.learn("192.0.2.1", undefined, true);
  book.learn("1.2.0.192.in-addr.arpa.", undefined, true);
  deepEqual(book.entries, []);
});

test("at most 500 names are kept, the latest", () => {
  const book = new Q.NameBook();
  for (let i = 0; i < 600; i++) book.learn(`h${i}.example.net`, "example.net.", true, i);
  equal(book.entries.length, 500);
  ok(book.entries.some((e) => e.name === "h599.example.net"));
  ok(!book.entries.some((e) => e.name === "h0.example.net"));
});

test("the zone is guessed without an SOA", () => {
  for (const [name, zone] of [["www.example.net", "example.net"], ["example.net", "example.net"], ["a.b.example.net", "b.example.net"],
    ["_443._tcp.www.example.net", "www.example.net"], ["net", ""]]) equal(Q.likelyZone(name), zone, name);
});

test("forget", () => {
  const book = new Q.NameBook();
  book.learn("www.example.net", "example.net.", true);
  book.learn("notexample.net", "notexample.net.", true);
  book.forget("example.net");
  deepEqual(book.zones, ["notexample.net"]);
  equal(book.entries.length, 1);
});

test("the type a name suggests", () => {
  for (const [name, type] of [["_dns.example.net", "SVCB"], ["_443._tcp.example.net", "TLSA"], ["_dmarc.example.net", "TXT"],
    ["s1._domainkey.example.net", "TXT"], ["192.0.2.1", "PTR"], ["www.example.net", null], ["_dns", null], ["", null]]) equal(Q.typeSuggested(name), type, name);
});

test("signatures follow what they cover", () => {
  const r = (type, covers) => ({ name: "a.", type, signature: covers && { covers } });
  const folded = Q.fold([r("SOA"), r("RRSIG", "NSEC"), r("NSEC"), r("RRSIG", "SOA"), r("RRSIG", "A")]);
  deepEqual(folded.map((x) => x.signature?.covers ?? x.type), ["SOA", "SOA", "NSEC", "NSEC", "A"]);
});

test("durations", () => {
  for (const [s, want] of [[0, "0 seconds"], [1, "1 second"], [300, "5 minutes"], [93784, "1 day, 2 hours"], [86405, "1 day"]]) equal(Q.duration(s), want);
});
