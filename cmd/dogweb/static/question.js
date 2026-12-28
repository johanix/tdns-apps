// Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
//
// What the controls say, as a dog command, and the names to complete from.
// Nothing here touches the page.

export const transports = {
  auto: { label: "Auto", option: "+discover" },
  udp: { label: "UDP", plain: true },
  tcp: { label: "TCP", option: "+tcp", plain: true },
  dot: { label: "DoT", option: "+dot", port: "853" },
  doh: { label: "DoH", option: "+doh", port: "443" },
  h3: { label: "H3", option: "+h3", port: "443" },
  doq: { label: "DoQ", option: "+doq", port: "853" },
};
const byOption = Object.fromEntries(Object.entries(transports).map(([id, t]) => [t.option, id]));
const byDogName = { "Do53": "udp", "Do53-TCP": "tcp", "DoT": "dot", "DoH": "doh", "DoQ": "doq" };

// The options that have controls of their own, or only say what is so anyway.
const elsewhere = new Set([...Object.keys(byOption), "+recurse", "+noadflag", "+retry"]);

// ---- names and servers

export function isAddress(s) {
  if (/^\d+(\.\d+){3}$/.test(s)) return s.split(".").every((n) => n.length < 4 && Number(n) < 256);
  if (!s.includes(":") || !/^[0-9a-f:.]+$/i.test(s)) return false;
  return URL.canParse(`http://[${s}]`);
}

// The name as it is sent, with its last dot: IDNA for one that is not ASCII.
// null if it is not a domain name.
export function ascii(typed) {
  let s = typed;
  if (s === ".") return s;
  if (/[\s"'`]|:\/\//.test(s) || /^[+@-]/.test(s)) return null;
  if (/[^\x21-\x7e]/.test(s)) {
    if (/[/?#@:\\%]/.test(s) || !URL.canParse("http://" + s)) return null;
    s = new URL("http://" + s).hostname;
  }
  if (s.endsWith(".")) s = s.slice(0, -1);
  if (s.length > 253 || !s.split(".").every((l) => l.length > 0 && l.length < 64)) return null;
  return s + ".";
}

// The server field: a name or an address, with a port or as a URL if need be.
// dog judges whether it is right; this only takes it apart.
export function readServer(text) {
  let rest = text.trim().replace(/^@/, "");
  if (!rest) return { server: null };
  const server = { host: "", port: "", path: "" };
  let transport;
  const url = rest.match(/^([a-z0-9]+):\/\/([^/]*)(\/.*)?$/i);
  if (url) {
    transport = { udp: "udp", dns: "udp", do53: "udp", tcp: "tcp", dot: "dot", tls: "dot", doh: "doh", https: "doh", doq: "doq", quic: "doq" }[url[1].toLowerCase()];
    rest = url[2];
    if (url[3] && url[3] !== "/" && url[3] !== "/dns-query") server.path = url[3];
  }
  const parts = rest.match(/^\[([^\]]*)\](?::(.*))?$/) ?? (isAddress(rest) ? null : rest.match(/^(.*):([^:]*)$/));
  server.host = parts ? parts[1] : rest;
  server.port = parts?.[2] ?? "";
  return { server, transport };
}

export function writeServer(server) {
  if (!server) return "";
  const v6 = server.host.includes(":");
  const place = server.port ? (v6 ? `[${server.host}]` : server.host) + ":" + server.port : server.host;
  return server.path ? `https://${v6 && !server.port ? `[${server.host}]` : place}${server.path}` : place;
}

// ---- the question

export function newQuestion() {
  return { name: "", type: "A", server: null, transport: "udp", direct: false, options: [], family: "", verbose: false };
}

export const get = (q, name) => q.options.find((o) => o.name === name);
export const drop = (q, ...names) => { q.options = q.options.filter((o) => !names.includes(o.name)); };
export function set(q, name, value = "") {
  drop(q, name);
  q.options.push(value ? { name, value } : { name });
}

// Another server has another certificate.
export function setServer(q, server) {
  if (server?.host !== q.server?.host) drop(q, "+pin", "+tlsa");
  q.server = server;
  q.direct = false;
}

// Asks the endpoint e, of a discovery, from now on: directly, and with the pin
// of its certificate if discovery verified that.
export function useEndpoint(q, e) {
  const overH3 = q.transport === "h3" && e.transport === "doh" && e.http?.includes("h3");
  const usual = transports[e.transport].port ?? "53";
  drop(q, "+pin", "+tlsa", "+ddrstrict", "+showpin");
  setServer(q, { host: e.address, port: String(e.port) === usual ? "" : String(e.port), path: e.path && e.path !== "/dns-query" ? e.path : "" });
  q.transport = overH3 ? "h3" : e.transport;
  q.direct = !transports[e.transport].plain;
  if (e.pin) set(q, "+pin", e.pin);
}

function broken(rules, names) {
  const has = (o) => names.includes(o);
  return rules.find((r) => has(r.option) && (r.not?.some(has) || (r.needs && !r.needs.some(has))));
}

const optionNames = (q) => [...q.options.map((o) => o.name), ...(q.family ? [q.family] : [])];

// Whether the server is first asked which transports it has, and where. dog
// does not do that with everything.
export function discovers(q, rules) {
  if (q.transport === "auto") return true;
  if (transports[q.transport].plain || q.direct || q.server?.path) return false;
  return !broken(rules.filter((r) => r.option === "+discover"), ["+discover", ...optionNames(q)]);
}

// Why the question cannot be asked, or should be asked in another way: its
// text, whether it blocks, and how to fix it.
export function problem(q, rules) {
  const judge = (q) => {
    const option = discovers(q, rules) ? "+discover" : transports[q.transport].option;
    return broken(rules, [...optionNames(q), ...(option ? [option] : [])]);
  };
  const rule = judge(q);
  if (rule) {
    const dot = { ...q, transport: "dot" };
    if (judge(dot) !== rule) return { text: rule.why, blocks: true, fix: { label: "Use DoT", question: dot } };
    const chase = ["+sigchase", "+algchase"]; // one button
    const out = chase.includes(rule.option) ? chase : [rule.option];
    const without = { ...q, options: q.options.filter((o) => !out.includes(o.name)) };
    return { text: rule.why, blocks: true, fix: { label: "Leave out " + out[0], question: without } };
  }
  if (get(q, "+tlsa") && (!q.server || isAddress(q.server.host))) {
    return { text: "The TLSA record is at the server's name, so the server has to be given by its name.", blocks: true };
  }
  const privacy = get(q, "+privacy");
  if (privacy && (privacy.value ?? "strict") === "strict" && transports[q.transport].plain) {
    return { text: "Strict privacy, but this site's own question goes out in cleartext.", blocks: false,
      fix: { label: "Use DoT", question: { ...q, transport: "dot" } } };
  }
  return null;
}

// Without a name, only these have something to ask.
export const needsName = (q) => q.transport !== "auto" && !get(q, "+showpin");

// The command that says the same as q; null if the name is not one.
export function command(q, rules, order = []) {
  const words = ["dog"];
  if (q.server) words.push("@" + writeServer(q.server));
  if (isAddress(q.name)) {
    words.push("-x", q.name);
    if (q.type !== "PTR") words.push(q.type);
  } else if (q.name) {
    const name = ascii(q.name);
    if (!name) return null;
    words.push(name);
    if (q.type !== "A") words.push(q.type);
  } else if (needsName(q)) {
    return null;
  }
  const { option } = transports[q.transport];
  if (q.transport !== "auto" && discovers(q, rules)) words.push("+discover=" + q.transport);
  else if (option) words.push(option);
  const place = (o) => { const i = order.indexOf(o.name); return i < 0 ? order.length : i; };
  for (const o of q.options.toSorted((a, b) => place(a) - place(b))) words.push(o.value ? `${o.name}=${o.value}` : o.name);
  if (q.family) words.push(q.family);
  if (q.verbose) words.push("-v");
  return words.join(" ");
}

// The question that a command asks, from what /parse says of it.
export function fromParsed(p) {
  const q = newQuestion();
  const reverse = p.reverse[0];
  q.name = reverse ?? p.names[0] ?? "";
  q.type = p.type || (reverse ? "PTR" : "A");
  if (p.server) q.server = { host: p.server, port: p.port, path: p.path === "/dns-query" ? "" : p.path };
  q.transport = byDogName[p.transport] ?? "udp";
  q.direct = !transports[q.transport].plain;
  q.family = p.ipv4Only ? "-4" : p.ipv6Only ? "-6" : "";
  q.verbose = p.verbose;
  for (const { name, value } of p.options) {
    if (name === "+h3") q.transport = "h3";
    else if (name === "+discover") {
      const asked = (value ?? "").toLowerCase();
      q.transport = !transports[asked]?.plain && transports[asked] ? asked : "auto";
      q.direct = false;
    } else if (name === "+recurse") drop(q, "+norecurse");
    else if (name === "+noadflag") drop(q, "+adflag");
    else if (name === "+privacy" && value?.toLowerCase() === "none") drop(q, name);
    else if (name === "+retry") set(q, "+tries", String(Number(value) + 1));
    else if (name === "+pin") q.options.push({ name, value });
    else if (!elsewhere.has(name)) set(q, name, value);
  }
  return q;
}

// The options to show under All.
export const listed = (options) => options.filter((o) => !elsewhere.has(o.name) && o.name !== "+discover");

// ---- the names

const limit = 500;
const week = 7 * 86400e3;
const plain = (s) => s.toLowerCase().replace(/\.$/, "");

// The names that were asked about, to complete new ones from. Its entries are
// { name, zone (whether it is one), uses, last }.
export class NameBook {
  constructor(entries = []) { this.entries = entries; }

  // zone is the zone the name is in, if the answer told. A name that does not
  // exist teaches its zone only.
  learn(asked, zone, exists, now = Date.now()) {
    const name = plain(asked);
    if (!name || isAddress(name) || name === "arpa" || name.endsWith(".arpa")) return;
    let apex = plain(zone ?? "");
    if (!apex.includes(".")) apex = exists ? likelyZone(name) : "";
    if (apex) this.#add(apex, true, now);
    if (exists && name !== apex) this.#add(name, false, now);
    if (this.entries.length > limit) {
      this.entries.sort((a, b) => b.last - a.last);
      this.entries.length = limit;
    }
  }

  #add(name, zone, now) {
    const known = this.entries.find((e) => e.name === name);
    if (known) Object.assign(known, { uses: known.uses + 1, last: now, zone: known.zone || zone });
    else this.entries.push({ name, zone, uses: 1, last: now });
  }

  forget(zone) {
    this.entries = this.entries.filter((e) => e.name !== zone && !e.name.endsWith("." + zone));
  }

  get zones() { return this.entries.filter((e) => e.zone).map((e) => e.name).sort(); }

  // The known names that continue what is typed, after any of its dots: the
  // longest typed part first, then the ones used most and latest.
  suggestions(typed, now = Date.now()) {
    const text = typed.toLowerCase();
    if (!text || isAddress(text) || /^[\d.:]*$/.test(text)) return [];
    const starts = [0];
    for (let i = 0; i < text.length; i++) if (text[i] === ".") starts.push(i + 1);
    // A dot after a name that is known, or in a zone that is, ends it.
    if (text.endsWith(".") && starts.some((s) => this.entries.some((e) => e.name === plain(text.slice(s))))) return [];
    const score = (e) => (e.uses * (e.zone ? 2 : 1)) / (1 + Math.max(0, now - e.last) / week);
    const found = new Map();
    for (const start of starts) {
      const part = text.slice(start);
      this.entries
        .filter((e) => e.name.startsWith(part) && e.name !== part && (part || e.zone))
        .sort((a, b) => score(b) - score(a))
        .forEach((e) => {
          const full = text.slice(0, start) + e.name;
          // tail is the known name in it; completes, that part of it is typed.
          if (!found.has(full)) found.set(full, { full, tail: e.name, completes: part !== "" });
        });
    }
    return [...found.values()];
  }
}

// Without an SOA or a signature in the answer: the name above the host, where
// _443._tcp and the like are not the host.
export function likelyZone(name) {
  const all = name.split(".");
  let labels = all.slice(all.findIndex((l) => !l.startsWith("_")));
  if (labels.length > 2 && labels.length === all.length) labels = labels.slice(1);
  return labels.length > 1 ? labels.join(".") : "";
}

// The type a name asks for by its form, or null.
export function typeSuggested(name) {
  if (isAddress(name)) return "PTR";
  const [first, second] = name.toLowerCase().split(".").filter((l) => l);
  if (!second) return null;
  if (first === "_dns") return "SVCB";
  if (first === "_dmarc" || second === "_domainkey") return "TXT";
  if (/^_\d+$/.test(first) && ["_tcp", "_udp", "_quic"].includes(second)) return "TLSA";
  return null;
}

// ---- the answer

// The records with each signature after the last record it covers.
export function fold(records) {
  const items = records.filter((r) => !r.signature);
  const type = (r) => r.signature?.covers ?? r.type;
  for (const sig of records.filter((r) => r.signature)) {
    const after = items.findLastIndex((r) => r.name.toLowerCase() === sig.name.toLowerCase() && type(r) === sig.signature.covers);
    items.splice(after < 0 ? items.length : after + 1, 0, sig);
  }
  return items;
}

// "2 days, 3 hours": the two largest units.
export function duration(seconds) {
  let left = Math.max(0, Math.round(seconds));
  const parts = [];
  for (const [unit, n] of [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]]) {
    const count = Math.floor(left / n);
    left -= count * n;
    if (count) parts.push(`${count} ${unit}${count === 1 ? "" : "s"}`);
    if (parts.length === 2 || (parts.length && !count)) break;
  }
  return parts.join(", ") || "0 seconds";
}
