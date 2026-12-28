// Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
"use strict";

const $ = (id) => document.getElementById(id);
let running = null; // the AbortController of the command that is running

function show(output, error) {
  // As text, always: what is in a DNS answer is up to whoever sent it.
  $("output").textContent = output;
  $("error").textContent = error;
  $("error").hidden = !error;
}

function busy(on) {
  $("ask").hidden = on;
  $("cancel").hidden = !on;
}

async function ask(command) {
  running?.abort();
  const mine = (running = new AbortController());
  busy(true);
  show("", "");
  try {
    const resp = await fetch("query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ command }),
      signal: mine.signal,
    });
    const result = await resp.json();
    if (running !== mine) return;
    const lines = result.warnings.map((w) => ";; " + w + "\n").join("");
    show(lines + result.text, result.error ?? "");
  } catch (e) {
    if (running !== mine) return;
    show("", e.name === "AbortError" ? "Cancelled." : "No answer from this site; try again.");
  }
  running = null;
  busy(false);
}

$("form").addEventListener("submit", (e) => {
  e.preventDefault();
  ask($("command").value);
});
$("cancel").addEventListener("click", () => running?.abort());
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") running?.abort();
});
