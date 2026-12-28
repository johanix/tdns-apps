# dogPhone

`dog` for the iPhone and the iPad, where the servers and the history are
in a sidebar. The controls choose what `dog`'s command line
chooses: server, transport, record type and options. The command they
amount to is always shown, and can be copied. A `dog` or `dig` command
pasted into the name field sets the controls.

"Edit" beside the command turns it into a field to type in, as in a
terminal. What is typed goes to `dog`'s own parser as it is, so all of
`dog`'s options work, zone transfers too, and `dog`'s own output is shown.
There is no shell: no quotes and no pipes. The arrows fetch earlier
commands, and `dog -h` lists the options.

It has two halves:

- The Go files here: the `v2/dog` package of tdns as a static library
  with a small C API. Requests and responses are JSON.
- `ios`: the app, in SwiftUI. It does no DNS itself.

## Building

Needs a Mac with Xcode 16 or later (Xcode 26 was used), Go and `cmake`.
The commands are for this directory. Build the library first, and again
whenever the Go code or a version in `go.mod` changes:

```bash
make
```

The first time, this also downloads and builds liboqs, for the
post-quantum algorithms that are not written in Go. The script that does
it comes with the `dnssec-algorithms` version in `go.mod`, and `make`
runs it again when that version changes.

Then open `ios/dogPhone.xcodeproj` and run the scheme `dogPhone`. For a phone, choose your team under Signing & Capabilities;
none is set in the project. The simulator needs a Mac with Apple
silicon, since the library is built for arm64 only.

## Tests

`make test` runs the library's tests; they too need macOS, and a liboqs
for it, which is built the first time. (A plain `go test` or `go build`
does not find liboqs.) The app's own
tests run in Xcode, or with:

```bash
xcodebuild -project ios/dogPhone.xcodeproj -scheme dogPhone -destination 'platform=iOS Simulator,name=iPhone 17 Pro' test
```

## What it keeps

Names asked about, history, settings and servers stay on the phone.
History and learned names are left out of its backups, and private mode
adds nothing to them. TSIG secrets are in the Keychain; a typed command
with a TSIG key (`-y`) is not kept at all.

## What it doesn't do yet

- Zone transfers (AXFR and IXFR) with the controls; a typed command can.
- Certificates from files: `+cafile`, `+cert` and `+key`. Servers are
  verified by pin, by TLSA, or by discovery.
- Validate SQIsign and QR-UOV signatures. The two are shown by name.
  The other post-quantum algorithms tdns knows are linked in.
