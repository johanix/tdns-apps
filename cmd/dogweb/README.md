# tdns-dogweb

[dog](https://github.com/johanix/tdns), the DNS query tool, as a public web
page: no installation, no terminal and no login.

The page sends a dog command line. dogweb parses it with dog's own parser,
checks it, runs it with dog's library, and shows what dog prints.

## The page

The controls make a dog command, which is always shown and is what is sent.
It can be edited or pasted instead, and then sets the controls. dog's own text
is shown first; "Cards" shows the same answer in parts, the chain of trust as a
list from the root down, and each transport that discovery found with a button
to use it. The names in an answer can be clicked.

The history, and the names that complete new ones, are kept in the browser
and nowhere else. In private mode nothing is added to them.

`https://dog.example.net/#q=dog+example.com+MX` fills in a question, and does
not ask it. What is after the `#` is not sent to the server.

`https://dog.example.net/#buttons=stats` shows the link `stats` from the config
in that browser, until it is told to forget.

The script is in two files, without a framework or a build step:
`static/question.js` is the logic, and `static/dogweb.js` the page. `go test`
tests the first with `node`, if it is installed.

## Run

Copy `tdns-dogweb.sample.yaml` to `/etc/tdns/tdns-dogweb.yaml`, set
`publicurl` and `contact`, and run it as a user of its own:

```sh
tdns-dogweb -config /etc/tdns/tdns-dogweb.yaml
```

A web server with TLS goes in front. With Caddy:

```
dog.example.net {
    reverse_proxy 127.0.0.1:8096
}
```

## What it refuses

Everyone on the internet may use the page, so `policy.go` limits what a
command can do:

- Private and other special addresses, checked when they are contacted. The
  host's own resolver is the exception.
- Ports other than 53, 443 and 853.
- Zone transfers, `+opcode`, `-y`, and all options that name a file.
- More than one name in a command, 3 attempts, or 5 seconds for each.

An option that is added to dog is refused until it is allowed in `policy.go`.

There are limits for each client, for each DNS server and in total. They are
in the config.

## Before the page is made public

- **The host's resolver answers everyone.** A command without a server goes to
  the first one in `/etc/resolv.conf`. If that resolver knows internal names,
  anyone can look them up. Use a host whose resolver knows only what the
  internet knows.
- **The host's address asks for everyone.** A DNS server that answers this
  host more openly than others, for instance because of an address list, does
  so for all visitors.
- **The web server's log** has the visitors' addresses too, and is not covered
  by the 14 days the page promises.

## Algorithms

Signatures made with ML-DSA-44, ML-DSA-65, ML-DSA-87 and SLH-DSA-128s can be
checked, beside the classical ones. The other post-quantum algorithms need C
libraries. dogweb knows their names only.
