PROG:=tdns-dogweb

GOOS ?= $(shell uname -s | tr A-Z a-z)
GO:=CGO_ENABLED=0 go
include ../../utils/Makefile.common

.PHONY: clean install

# The name of the sample ends in .sample.yaml, so installing it never
# overwrites a config.
install:
	mkdir -p /etc/tdns
	install -s -b -c ${PROG} /usr/local/libexec/
	install -c -m 0644 ${PROG}.sample.yaml /etc/tdns/

clean:
	rm -f $(PROG)
	find . -type f -name '*~' -delete
