# **tdns-reporter**

Description

**tdns-reporter** is a small, single-purpose service. It listens for
TSIG-signed NOTIFY messages with an EDNS(0) Reporter option attached
and, when the error channel is enabled, for RFC 9567 error channel
queries.

The intent is to provide a reporting channel for multi provider DNS
errors and problems.

The tdns-cli tool has a sub command, "auth report", meant to test and
demonstrate this functionality. Example:

tdns-cli auth report -z example.com -S johani -D "no coffee"

Arguments are:
-z zonename
-S sender    name of sender (a corresponding TSIG key with name {sender}.key. must
		   exist in the tdns-cli.yaml config file).
--ede num    EDE code point to set
-D "details" additional text describing the problem

Note: in the tdns version this app is built against, "auth report"
stops before it sends anything, with the error "unknown shorthand
flag: 'z' in -z". Until that is fixed in tdns, it cannot be used to
test the reporter.

Configuration (tdns v2)

The error channel ("errorchannel" in reporters.active) listens on
reporters.errorchannel.listen. It always serves Do53 there, and adds
any of dot, doh and doq that listeners.transports names when the
certificate in listeners.certfile and listeners.keyfile loads. A config
written for the v1 library may have a dnsengine: block: v2 refuses to
start with one, so move its transports, certfile and keyfile settings
to listeners: and remove the block. The address stays in
reporters.errorchannel.listen.

The management API is served on apiserver.addresses over TLS 1.3, with
clients by certificate pin in the access file, and on the local admin
socket. reporter.api.listen and apiserver.apikey are no longer read.

At start, v2 lists reporters among the "unknown config keys ignored".
That is expected: the reporter reads the reporters: block itself.
