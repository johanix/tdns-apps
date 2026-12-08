// The shared library module for tdns-apps.
//
// The apps under cmd/ are thin: a main.go that wires up cobra and nothing
// else. Everything they actually do lives here, so that two apps can use the
// same code -- which is the point, since tdns-zonegen generates the zones that
// tdns-traffic is then pointed at.
//
// It is a module of its own rather than part of a repo-wide one because the
// apps do not agree on their dependencies: zonegen is built against tdns/v2
// and the johanix fork of github.com/miekg/dns at the tag tdns/v2 was built
// with, and traffic needs neither tdns/v2 nor that tag. Traffic needs only
// tdns's core module, for its discovery package (v2/core/discovery), which
// dog uses too; core has no cgo. Discovery reads the oots SvcParam (key 12),
// the transport signal of an authoritative server, which only the fork has.
module github.com/johanix/tdns-apps/lib

go 1.25.0

require (
	github.com/johanix/tdns/v2/core v0.0.0-20261208165528-e0173ed37815
	github.com/miekg/dns v1.1.72
	github.com/quic-go/quic-go v0.59.1
	github.com/spf13/cobra v1.9.1
	github.com/spf13/pflag v1.0.6
	github.com/spf13/viper v1.19.0
)

require (
	github.com/fsnotify/fsnotify v1.7.0 // indirect
	github.com/hashicorp/hcl v1.0.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/magiconair/properties v1.8.7 // indirect
	github.com/mitchellh/mapstructure v1.5.0 // indirect
	github.com/pelletier/go-toml/v2 v2.2.2 // indirect
	github.com/sagikazarmark/locafero v0.4.0 // indirect
	github.com/sagikazarmark/slog-shim v0.1.0 // indirect
	github.com/sourcegraph/conc v0.3.0 // indirect
	github.com/spf13/afero v1.11.0 // indirect
	github.com/spf13/cast v1.6.0 // indirect
	github.com/subosito/gotenv v1.6.0 // indirect
	go.uber.org/atomic v1.9.0 // indirect
	go.uber.org/multierr v1.9.0 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/exp v0.0.0-20230905200255-921286631fa9 // indirect
	golang.org/x/mod v0.35.0 // indirect
	golang.org/x/net v0.55.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/text v0.37.0 // indirect
	golang.org/x/tools v0.44.0 // indirect
	gopkg.in/ini.v1 v1.67.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

// A replace applies only in the main module, so this one does not reach
// cmd/traffic: its go.mod says the same, and the two name the same tag.
// Nor does v2/core's own replace reach here: keep this at the tag the
// required v2/core names.
replace github.com/miekg/dns => github.com/johanix/dns v1.1.72-johanix.6
