// Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
//
// The page. What it puts there of an answer goes in as text, always: what is in
// a DNS answer is up to whoever sent it.

import * as Q from "./question.js";

const $ = (id) => document.getElementById(id);
const setup = JSON.parse($("setup").textContent);
const order = setup.options.map((o) => o.name);

const usualTypes = ["A", "AAAA", "NS", "SOA", "MX", "TXT", "HTTPS", "SVCB", "DS", "DNSKEY"];
const usualOptions = ["+dnssec", "+privacy", "+sigchase", "+norecurse", "+oots"];
const prefixes = ["_dns.", "_dmarc.", "_443._tcp.", "www."];
const mostHistory = 100;
const mostText = 200_000;

// el("a.quiet", { href }, "text", node): an element. Strings become text nodes.
function el(what, props = {}, ...children) {
  const [tag, ...classes] = what.split(".");
  const e = document.createElement(tag);
  if (classes.length) e.className = classes.join(" ");
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith("aria-")) e.setAttribute(k, v);
    else e[k] = v;
  }
  e.append(...children.filter((c) => c != null));
  return e;
}
const button = (label, onclick, on) =>
  el("button.chip", { type: "button", onclick, ...(on === undefined ? {} : { "aria-pressed": on }) }, label);

// ---- what this browser remembers

const store = {
  get(key, otherwise) {
    try {
      return JSON.parse(localStorage.getItem("dogweb." + key)) ?? otherwise;
    } catch {
      return otherwise;
    }
  },
  set(key, value) {
    try {
      localStorage.setItem("dogweb." + key, JSON.stringify(value));
    } catch { /* full, or not allowed: then nothing is remembered */ }
  },
};
// Read each time, since other tabs change them too.
const history_ = () => store.get("history", []);
const names = () => new Q.NameBook(store.get("names", []));

function remember(line, server, response) {
  if (store.get("private", false)) return;
  const { answer, chain, discovery } = response;
  if (!answer && !chain && !discovery) return;
  store.set("history", [{ line, server, at: Date.now() }, ...history_().filter((h) => h.line !== line)].slice(0, mostHistory));
  const book = names();
  if (["NOERROR", "NXDOMAIN"].includes(answer?.rcode)) {
    book.learn(answer.name, answer.zone, answer.rcode === "NOERROR");
  } else if (chain) {
    book.learn(chain.name, chain.zone, !chain.steps.some((s) => s.answer && s.lines[0] === "There is no such name."));
  }
  store.set("names", book.entries);
  showMemory();
}

function forgetEverything() {
  if (!confirm("Forget the history, all learned names, and the buttons to other sites?")) return;
  for (const key of ["history", "names", "sites"]) store.set(key, []);
  showMemory();
  showSites();
}

function openMemory(open) {
  $("memory").classList.toggle("open", open);
  $("open-memory").setAttribute("aria-expanded", open);
}

function showMemory() {
  const history = history_();
  $("servers").replaceChildren(...[...new Set(history.map((h) => h.server).filter((s) => s))].map((value) => el("option", { value })));
  const forget = (what, act) => el("button.forget", { type: "button", title: "Forget", "aria-label": "Forget " + what, onclick: () => { act(); showMemory(); } }, "×");
  const isPrivate = el("input", { type: "checkbox", checked: store.get("private", false), onchange: (e) => store.set("private", e.target.checked) });
  const zones = names().zones;
  $("memory").replaceChildren(
    el("h2", {}, "History"),
    history.length ? el("ul", {}, ...history.map((h) => el("li", {},
      el("button.line", { type: "button", title: new Date(h.at).toLocaleString(), onclick: () => { openMemory(false); setCommand(h.line); readCommand(); } }, h.line.replace(/^dog /, "")),
      forget(h.line, () => store.set("history", history_().filter((x) => x.line !== h.line)))))) : el("p.quiet", {}, "No queries yet"),
    ...(zones.length ? [el("h2", {}, "Learned domains"), el("ul", {}, ...zones.map((z) => el("li", {},
      el("span.line", {}, z), forget(z, () => { const b = names(); b.forget(z); store.set("names", b.entries); }))))] : []),
    el("label", {}, isPrivate, " Private mode: remember nothing new"),
    el("button", { type: "button", onclick: forgetEverything }, "Forget everything"),
    el("p.quiet", {}, "This is kept in this browser, and not on the server."));
}

// The sites that a link here has named, and that the config has an address for.
function showSites() {
  $("sites").replaceChildren(...store.get("sites", [])
    .filter((name) => Object.hasOwn(setup.buttons ?? {}, name))
    .map((name) => el("a", { href: setup.buttons[name] }, name)));
}

// ---- the question

let q = Q.newQuestion();
let typed = null; // the command as it was typed; null when the controls make it
let unread = false; // the typed command is not in the controls yet
let typeWasSuggested = false;
let notice = null; // { text, label, act }

// change is what every control does: it changes q, and the command follows.
async function change(act) {
  if (unread && !(await readCommand())) return;
  typed = null;
  notice = null;
  act(q);
  render();
}

const isCommand = (text) => /^\s*(dog|dig)\s/i.test(text);

function commandLine() {
  if (typed !== null) return typed;
  if (isCommand(q.name)) return q.name;
  return Q.command(q, setup.rules, order) ?? Q.command({ ...q, name: "name" }, setup.rules, order).replace(" name.", "");
}

let pause;
function setCommand(text) {
  typed = text;
  unread = true;
  notice = null;
  clearTimeout(pause);
  pause = setTimeout(readCommand, 400);
  render();
}

// Sets the controls from the typed command. False if it cannot be asked.
async function readCommand() {
  clearTimeout(pause);
  const text = typed;
  let p;
  try {
    p = await post("parse", text);
  } catch {
    p = { error: "No answer from this site; try again." };
  }
  if (typed !== text) return false; // it was changed meanwhile
  if (p.error) {
    notice = { text: p.error };
  } else {
    unread = false;
    typeWasSuggested = false;
    q = Q.fromParsed(p);
    // A command that is not finished yet is no reason to complain.
    notice = p.refused && q.name ? { text: p.refused } : null;
  }
  render();
  return !p.error;
}

async function post(path, command, signal) {
  const resp = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ command }), signal });
  return resp.json();
}

function setName(text) {
  q.name = text;
  const type = Q.typeSuggested(text);
  if (type && (q.type === "A" || typeWasSuggested)) {
    q.type = type;
    typeWasSuggested = true;
  } else if (!type && typeWasSuggested) {
    q.type = "A";
    typeWasSuggested = false;
  }
}

function suggestions() {
  return isCommand(q.name) ? [] : names().suggestions(q.name).slice(0, 6);
}
const completion = (found) => (found[0]?.completes ? found[0].full + "." : null);

$("name").addEventListener("input", (e) => {
  const text = e.target.value;
  if (isCommand(text) && e.inputType === "insertFromPaste") {
    setCommand(text.trim());
    readCommand();
    return;
  }
  change(() => {
    // A space takes the completion; there is none in a name.
    if (/\s$/.test(text) && !isCommand(text)) {
      q.name = text.trim();
      setName(completion(suggestions()) ?? q.name);
    } else {
      setName(text);
    }
  });
});
$("name").addEventListener("keydown", (e) => {
  if (e.key !== "Tab" || e.shiftKey) return;
  const full = completion(suggestions());
  if (!full) return;
  e.preventDefault();
  change(() => setName(full));
});
$("name").addEventListener("scroll", showGhost);
$("server").addEventListener("input", (e) => change(() => {
  const { server, transport } = Q.readServer(e.target.value);
  Q.setServer(q, server);
  if (transport) {
    q.transport = transport;
    q.direct = !Q.transports[transport].plain;
  }
}));
$("server").addEventListener("change", (e) => { e.target.value = Q.writeServer(q.server); });
$("command").addEventListener("input", (e) => setCommand(e.target.value));

// The arrows of a shell.
let recalled = -1, draft = "";
$("command").addEventListener("keydown", (e) => {
  if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
  e.preventDefault();
  const lines = history_().map((h) => h.line);
  if (recalled >= 0 && lines[recalled] !== e.target.value) recalled = -1;
  if (recalled < 0) draft = e.target.value;
  const next = recalled + (e.key === "ArrowUp" ? 1 : -1);
  if (next < -1 || next >= lines.length) return;
  recalled = next;
  setCommand(next < 0 ? draft : lines[next]);
});

// ---- the controls

function toggle(name) {
  if (name === "+sigchase") {
    const on = Q.get(q, "+sigchase") || Q.get(q, "+algchase");
    Q.drop(q, "+sigchase", "+algchase");
    if (!on) for (const o of ["+sigchase", "+algchase"]) Q.set(q, o);
  } else if (name === "+privacy") {
    const now = Q.get(q, name);
    if (!now) Q.set(q, name);
    else if ((now.value ?? "strict") === "strict") Q.set(q, name, "opportunistic");
    else Q.drop(q, name);
  } else if (Q.get(q, name)) {
    Q.drop(q, name);
  } else {
    Q.set(q, name);
  }
}

function chipLabel(o) {
  const { value } = Q.get(q, o.name) ?? {};
  if (o.name === "+privacy" && Q.get(q, o.name)) return `Privacy: ${value ?? "strict"}`;
  return value ? `${o.label}: ${value}` : o.label;
}

function showChips() {
  const chase = Q.get(q, "+algchase") && !Q.get(q, "+sigchase");
  const isOn = (o) => !!Q.get(q, o.name) || (o.name === "+sigchase" && !!chase);
  // The usual ones stay where they are; others are here while they are on.
  const usual = usualOptions.map((n) => setup.options.find((o) => o.name === n)).filter((o) => o);
  const others = Q.listed(setup.options).filter((o) => !usualOptions.includes(o.name) && o.name !== "+algchase" && Q.get(q, o.name));
  const chip = (o) => Object.assign(button(chipLabel(o), () => change(() => toggle(o.name)), isOn(o)), { title: `${o.help} (${o.name})` });
  const family = q.family && button(q.family === "-4" ? "IPv4 only" : "IPv6 only", () => change(() => { q.family = ""; }), true);
  $("chips").replaceChildren(button("All", () => { showOptions(); $("all").showModal(); }), ...[...usual, ...others].map(chip), ...(family ? [family] : []));
}

function showOptions() {
  const control = (o) => {
    const given = Q.get(q, o.name);
    const put = (value) => change(() => (value === null ? Q.drop(q, o.name) : Q.set(q, o.name, value)));
    const id = "option" + o.name;
    const optional = o.value?.startsWith("[");
    const choices = o.value?.includes("|") || optional ? o.value.replace(/[[\]]/g, "").split("|") : null;
    if (choices) {
      const select = el("select", { id, onchange: (e) => put(e.target.value === "off" ? null : e.target.value === "on" ? "" : e.target.value) },
        el("option", { value: "off" }, "off"), ...(optional ? [el("option", { value: "on" }, "on")] : []),
        ...choices.map((c) => el("option", { value: c }, c)));
      select.value = !given ? "off" : given.value ?? "on";
      return select;
    }
    if (o.value) {
      return el("input", { id, type: "text", placeholder: o.value, value: given?.value ?? "", inputMode: o.value === "N" || o.value === "seconds" ? "numeric" : "text",
        autocapitalize: "off", spellcheck: false, onchange: (e) => put(e.target.value.trim() || null) });
    }
    return el("input", { id, type: "checkbox", checked: !!given, onchange: (e) => put(e.target.checked ? "" : null) });
  };
  const row = (id, label, name, help, input) => el("div.option", {}, el("label", { htmlFor: id }, el("b", {}, label), " ", el("code", {}, name), el("span", {}, help)), input);
  const family = el("select", { id: "family", onchange: (e) => change(() => { q.family = e.target.value; }) },
    el("option", { value: "" }, "any"), el("option", { value: "-4" }, "IPv4 only"), el("option", { value: "-6" }, "IPv6 only"));
  family.value = q.family;
  $("options").replaceChildren(row("family", "Address family", "-4 -6", "How the server is reached", family),
    ...Q.listed(setup.options).map((o) => row("option" + o.name, o.label, o.name, o.help, control(o))));
}

function showTypes() {
  const first = Q.typeSuggested(q.name);
  const likely = [...(first ? [first] : []), ...usualTypes.filter((t) => t !== first)];
  const choose = (type) => change(() => { q.type = type; typeWasSuggested = false; });
  const other = !likely.includes(q.type);
  const select = el("select.chip", { "aria-label": "Other record types", onchange: (e) => e.target.value && choose(e.target.value) },
    el("option", { value: "" }, "Other"), ...setup.types.map((t) => el("option", { value: t }, t)));
  select.value = other ? q.type : "";
  select.classList.toggle("on", other);
  $("types").replaceChildren(...likely.map((t) => button(t, () => choose(t), t === q.type)), select);
}

function showGhost() {
  const input = $("name");
  const full = document.activeElement === input ? completion(suggestions()) : null;
  // A name that scrolls in its field would not line up with it.
  const fits = full && input.scrollWidth <= input.clientWidth;
  $("ghost").replaceChildren(...(fits ? [el("i", {}, q.name), full.slice(q.name.length, -1)] : []));
}

function showBanner() {
  let b = notice;
  if (!b && typed === null) {
    const p = Q.problem(q, setup.rules);
    if (p) b = { text: p.text, label: p.fix?.label, act: () => change(() => { q = p.fix.question; }) };
  }
  $("banner").hidden = !b;
  if (!b) return;
  const [text, fix] = $("banner").children;
  text.textContent = b.text;
  fix.hidden = !b.label;
  fix.textContent = b.label ?? "";
  fix.onclick = b.act;
}

for (const [id, t] of Object.entries(Q.transports)) {
  const input = el("input", { type: "radio", name: "transport", value: id, onchange: () => change(() => { q.transport = id; q.direct = false; }) });
  $("transports").append(el(t.plain ? "label" : "label.encrypted", {}, input, el("span", {}, t.label)));
}

function render() {
  for (const input of $("transports").querySelectorAll("input")) input.checked = input.value === q.transport;
  showChips();
  showTypes();
  if ($("name").value !== q.name) $("name").value = q.name;
  if (document.activeElement !== $("server")) $("server").value = Q.writeServer(q.server);
  $("type").textContent = q.type;
  const line = commandLine();
  if ($("command").value !== line) $("command").value = line;
  const found = suggestions();
  const more = found.length || !q.name || isCommand(q.name) || Q.isAddress(q.name) ? [] : prefixes.filter((p) => !q.name.startsWith(p));
  $("suggestions").replaceChildren(
    ...found.map((s) => button(s.tail, () => take(s.full + "."))),
    ...more.map((p) => button(p, () => take(p + q.name))),
    ...(found.length || more.length ? [] : [el("span.quiet", {}, "Enter sends the query, Tab completes a name, Esc stops.")]));
  showGhost();
  showBanner();
}

async function take(name) {
  await change(() => setName(name));
  $("name").focus();
}
$("name").addEventListener("focus", showGhost);
$("name").addEventListener("blur", showGhost);

// ---- asking

let running = null; // the AbortController of the command that is running
let shown = null; // { line, response, question }

async function ask() {
  if (typed === null && isCommand(q.name)) setCommand(q.name.trim());
  if (typed !== null) {
    if (unread && !(await readCommand())) return;
    if (notice) return;
  } else {
    q.name = q.name.trim();
    if (Q.problem(q, setup.rules)?.blocks) return;
    if (Q.command(q, setup.rules, order) === null) {
      notice = { text: q.name ? "That is not a domain name or an address." : "Type a name or an address first." };
      render();
      $("name").focus();
      return;
    }
  }
  run(commandLine(), structuredClone(q));
}

async function run(line, question) {
  running?.abort();
  const mine = (running = new AbortController());
  busy(true, "Querying " + (Q.writeServer(question.server) || "this site's resolver"));
  let response;
  try {
    response = await post("query", line, mine.signal);
  } catch (e) {
    response = { text: "", warnings: [], cancelled: e.name === "AbortError", error: "No answer from this site; try again." };
  }
  if (running !== mine) return; // another question has taken over
  running = null;
  busy(false, response.cancelled ? "Stopped" : "");
  if (response.cancelled) return;
  shown = { line, response, question };
  showResult();
  remember(line, Q.writeServer(question.server), response);
}

function busy(on, status) {
  $("ask").hidden = on;
  $("stop").hidden = !on;
  $("status").textContent = status;
  $("result").classList.toggle("old", on);
}

async function follow(name) {
  await change(() => {
    q.name = name;
    q.type = "A";
    typeWasSuggested = false;
  });
  ask();
}

$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  ask();
});
$("stop").addEventListener("click", () => running?.abort());
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || $("all").open) return;
  if ($("memory").classList.contains("open")) openMemory(false);
  else running?.abort();
});

// ---- the answer

const nameLink = (name) => el("a", { href: "#" + new URLSearchParams({ q: "dog " + name }), onclick: (e) => {
  if (e.metaKey || e.ctrlKey || e.shiftKey) return; // a tab of its own, which only fills it in
  e.preventDefault();
  follow(name);
} }, name);

const notes = (kind, lines) => (lines.length ? el("div.note." + kind, {}, ...lines.map((l) => el("p", {}, l))) : null);
const pill = (text, kind = "plain") => el("span.pill." + kind, {}, text);

// dog's own text, with the names in it that can be asked for next as links.
function textView(r) {
  const targets = new Set((r.answer?.sections ?? []).flatMap((s) => s.records.map((rec) => rec.target)).filter((t) => t));
  const text = r.text.slice(0, mostText);
  const parts = targets.size ? text.split(/(\s+)/).map((word) => (targets.has(word) ? nameLink(word) : word)) : [text];
  return [notes("warning", r.warnings), r.text.length > mostText && notes("warning", ["Only the first part of the output is shown."]), text && el("pre", {}, ...parts)];
}

function recordView(rec, asked) {
  if (rec.signature) {
    const s = rec.signature, left = s.expires - Date.now() / 1000;
    const owner = rec.name.toLowerCase() === asked.toLowerCase() ? "" : rec.name + " ";
    return el("div.record.signature", {}, `${owner}${s.covers} signed by ${s.signer} ${s.algorithm}, key ${s.keyTag}. `,
      left > 0 ? `Expires in ${Q.duration(left)}.` : el("strong", {}, `Expired ${Q.duration(-left)} ago.`));
  }
  const at = rec.target ? rec.data.indexOf(rec.target) : -1;
  const data = at < 0 ? [rec.data] : [rec.data.slice(0, at), nameLink(rec.target), rec.data.slice(at + rec.target.length)];
  const details = [rec.name.toLowerCase() === asked.toLowerCase() ? null : rec.name, rec.type, rec.note, "TTL " + Q.duration(rec.ttl)];
  return el("div.record", {}, el("div.data", {}, ...data), el("div.quiet", {}, details.filter((d) => d).join(" · ")));
}

const transportLabel = { "Do53": "UDP", "Do53-TCP": "TCP" };

function answerView(a, question) {
  const transport = question.transport === "h3" ? "H3" : transportLabel[a.transport] ?? a.transport;
  let nothing = null;
  if (!a.sections.some((s) => s.title === "Answer")) {
    if (a.rcode === "NXDOMAIN") nothing = "This name does not exist." + (a.zone ? ` The zone is ${a.zone}` : "");
    else if (a.rcode === "NOERROR") nothing = `No ${a.type} records in the answer.`;
  }
  return [
    el("h2.asked", {}, a.name, " ", el("span", {}, a.type)),
    el("p.pills", {}, pill(a.rcode, a.rcode === "NOERROR" ? "good" : "bad"),
      pill((question.transport === "auto" ? "Auto → " : "") + transport, a.transport.startsWith("Do53") ? "plain" : "good"),
      pill(`${a.millis} ms`), ...a.flags.map((f) => pill(f.toUpperCase(), f === "ad" ? "good" : "plain"))),
    nothing && el("p.quiet", {}, nothing),
    ...a.sections.map((s) => el("section", {}, el("h3", {}, s.title), ...Q.fold(s.records).map((r) => recordView(r, a.name)))),
    a.edns.length ? el("section", {}, el("h3", {}, "EDNS"), ...a.edns.map((e) => el("div.record.data", {}, e))) : null,
    el("p.quiet", {}, `From ${a.remote || a.server}`),
  ];
}

const verdictKind = { secure: "good", insecure: "warn", bogus: "bad" };
const verdictSign = { secure: "✓", insecure: "–", bogus: "✕" };

// The chain of trust, from the root down.
function chainView(c, question) {
  const t = Q.transports[question.transport];
  const step = (s) => {
    const kind = verdictKind[s.status] ?? "plain";
    return el("li." + kind, {},
      el("span.sign", { "aria-hidden": "true" }, verdictSign[s.status] ?? "?"),
      el("div", {},
        el("b.data", {}, s.title), " ", el("span.verdict", {}, s.status),
        ...s.lines.map((l) => el(s.answer ? "div.data" : "div", {}, l)),
        s.notes.length ? el("details", { open: s.status !== "secure" }, el("summary", {}, "Details"), ...s.notes.map((n) => el("p", {}, n))) : null));
  };
  return [
    el("h2.asked", {}, c.name, " ", el("span", {}, c.type)),
    el("p.pills", {}, pill(c.status.toUpperCase(), verdictKind[c.status]), pill(t.label, t.plain ? "plain" : "good"), pill(`${c.millis} ms`)),
    el("ol.chain", {}, ...c.steps.map(step)),
    el("p.quiet", {}, `Trust anchor: ${c.anchor}. Queried ${c.server}.`),
  ];
}

// The transports that discovery found, each with a button to ask it.
function discoveryView(d) {
  const row = (e) => {
    const details = [`Port ${e.port}`, e.name, e.http?.join("+"), e.verdict, e.note].filter((x) => x).join(" · ");
    const use = async () => {
      await change(() => Q.useEndpoint(q, e));
      if (q.name) ask();
    };
    return el("li", {}, el("div", {}, el("div.data", {}, `${Q.transports[e.transport]?.label ?? e.transport} ${e.address}`),
      el(e.verdict === "unverified" ? "div.quiet.unverified" : "div.quiet", {}, details)),
      Q.transports[e.transport] ? el("button", { type: "button", "aria-label": `Use ${e.transport} at ${e.address}`, onclick: use }, "Use") : null);
  };
  return [el("section", {}, el("h2", {}, "Transports of " + d.target),
    el("p.quiet", {}, (d.kind ? d.kind + ", " : "") + d.summary), el("ul.endpoints", {}, ...d.endpoints.map(row)))];
}

// What dog warns about, for the cards. Without an answer there was no
// certificate to verify, and the lines with *** repeat the error.
function cardNotes(r) {
  return r.warnings
    .filter((w) => r.answer || r.chain || !/^(WARNING: server certificate|\*\*\*)/.test(w))
    .map((w) => (w.startsWith("WARNING: server certificate NOT verified")
      ? "Encrypted, but the server's certificate was not verified. TLSA or a pin, under All, checks it." : w));
}

function showResult() {
  if (!shown) return;
  const { response: r, question } = shown;
  const some = r.answer || r.chain || r.discovery;
  const cards = store.get("cards", false) && some;
  $("view").hidden = !some;
  $("view").textContent = cards ? "dog's text" : "Cards";
  const { label, port } = Q.transports[question.transport];
  const direct = r.error?.startsWith("discovery found no usable") && question.transport !== "auto" &&
    el("button", { type: "button", onclick: async () => {
      await change(() => { q = structuredClone(question); q.direct = true; });
      ask();
    } }, `Try ${label} on port ${question.server?.port || port} anyway`);
  $("result").replaceChildren(...[
    r.error && notes("error", [direct ? `This server does not say that it has ${label}.` : r.error]), direct,
    ...(cards ? [notes("warning", cardNotes(r)), ...(r.chain ? chainView(r.chain, question) : []),
      ...(r.answer ? answerView(r.answer, question) : []), ...(r.discovery ? discoveryView(r.discovery) : [])] : textView(r)),
  ].filter((x) => x));
  $("answer").scrollTop = 0;
}

$("view").addEventListener("click", () => {
  store.set("cards", !store.get("cards", false));
  showResult();
});

// ---- copying and links

async function copy(e, text) {
  const b = e.currentTarget, label = b.textContent;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    $("command").select(); // the browser does not let the page copy
    return;
  }
  if (label === "Copied") return;
  b.textContent = "Copied";
  setTimeout(() => { b.textContent = label; }, 1500);
}
$("copy").addEventListener("click", (e) => copy(e, commandLine()));
$("link").addEventListener("click", (e) => copy(e, `${location.origin}/#${new URLSearchParams({ q: commandLine() })}`));

// A link here can fill in a question, but never asks it, and can name sites to
// have buttons to. What is after the # is not sent to the server.
function readLink() {
  const link = new URLSearchParams(location.hash.slice(1));
  if (link.has("buttons")) {
    const asked = link.get("buttons").split(",").filter((name) => Object.hasOwn(setup.buttons ?? {}, name));
    store.set("sites", [...new Set([...store.get("sites", []), ...asked])]);
  }
  if (location.hash) history.replaceState(null, "", location.pathname);
  if (link.get("q")) {
    setCommand(link.get("q").slice(0, 2000));
    readCommand();
  }
}
addEventListener("hashchange", () => { readLink(); showSites(); });
$("open-memory").addEventListener("click", () => openMemory(!$("memory").classList.contains("open")));

readLink();
showSites();
showMemory();
render();
