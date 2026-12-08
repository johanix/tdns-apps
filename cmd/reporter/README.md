# **tdns-reporter**

Description

**tdns-reporter** is a small, single-purpose service that only listens
for TSIG-signed NOTIFY messages with an EDNS(0) Reporter option attached.

The intent is to provide a reporting channel for multi provider DNS
errors and problems.

The tdns-cli tool has a new sub command, "report" which may be used to
test and demonstrate this functionality. Example:

tdns-cli report -z example.com -S johani -D "no coffee"

Arguments are:
-z zonename
-S sender    name of sender (a corresponding TSIG key with name {sender}.key. must
		   exist in the tdns-cli.yaml config file).
--ede num    EDE code point to set
-D "details" additional text describing the problem

Configuration (tdns v2)

The error channel ("errorchannel" in reporters.active) listens on
reporters.errorchannel.listen, over Do53 unless listeners.transports names
other transports. v2 refuses a config that still has a dnsengine: block,
and the reporter does not start. A config written for the v1 library may
have set dnsengine.transports, dnsengine.certfile or dnsengine.keyfile:
move those settings to listeners: and remove the block. The address stays
in reporters.errorchannel.listen.

The management API is served on apiserver.addresses over TLS 1.3, with
clients by certificate pin in the access file, and on the local admin
socket. reporter.api.listen and apiserver.apikey are no longer read.
