/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/viper"
)

// setAppDetails tells the tdns library which app this is. MainInit derives
// the default config file (/etc/tdns/tdns-reporter.yaml) from the name, and
// the type selects the reporter's config checks and its answer to error
// channel queries.
func setAppDetails() {
	tdns.Globals.App.Type = tdns.AppTypeReporter
	tdns.Globals.App.Version = appVersion
	tdns.Globals.App.Name = appName
	tdns.Globals.App.Date = appDate
}

// activeReporters says which of the two servers reporters.active asks for:
// "notify" (the NOTIFY-only server) and "errorchannel" (the DNS engine, for
// RFC 9567 error channel reports). An empty list means notify only.
func activeReporters(active []string) (notify, errorChannel bool) {
	if len(active) == 0 {
		active = []string{"notify"}
	}
	for _, srv := range active {
		switch srv {
		case "notify":
			notify = true
		case "errorchannel":
			errorChannel = true
		}
	}
	return notify, errorChannel
}

// setErrorChannelListener points the DNS engine at addr. The engine always
// serves Do53 there, and adds DoT, DoH or DoQ when listeners.transports
// names them and listeners.certfile and keyfile load. Naming do53 when the
// config names no transports keeps the engine from warning that it is
// missing. In tdns v2 the engine listens where listeners: says; in v1 that
// was dnsengine:.
func setErrorChannelListener(conf *tdns.Config, addr string) {
	conf.Listeners.Addresses = []string{addr}
	if len(conf.Listeners.Transports) == 0 {
		conf.Listeners.Transports = []string{"do53"}
	}
}

// registerErrorChannelHandler makes the DNS engine answer queries at all.
// The library's default query handler is what answers an error channel
// report for a reporter (a well-formed _er. name is logged and answered
// NOERROR, anything else is REFUSED), but MainInit registers it only for
// an app that serves zones, which a reporter does not. Without it the
// engine REFUSES every query, reports included. In tdns v1 the engine did
// this itself.
//
// Registered after MainInit, so it lands once, in the library's list of
// handlers for all query types. Were it registered by MainInit too (a
// reporter config with zones), the first copy answers every query and the
// second is never asked.
func registerErrorChannelHandler() error {
	return tdns.RegisterQueryHandler(0, tdns.DefaultQueryHandler)
}

func main() {
	var conf tdns.Config

	setAppDetails()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := conf.MainInit(ctx, ""); err != nil { // Empty string means derive from Globals.App.Name
		tdns.Shutdowner(&conf, fmt.Sprintf("init: %v", err))
	}

	router, err := conf.SetupSimpleAPIRouter(ctx)
	if err != nil {
		tdns.Shutdowner(&conf, fmt.Sprintf("router: %v", err))
	}

	// The management API, served as every tdns v2 daemon serves it: TLS 1.3
	// on apiserver.addresses, clients by certificate pin in the access file,
	// and the local admin socket. tdns v2 has no API key, so the plain HTTP
	// server on reporter.api.listen that v1 ran here would refuse every
	// request.
	if err := tdns.APIdispatcher(&conf, router, conf.Internal.APIStopCh); err != nil {
		tdns.Shutdowner(&conf, fmt.Sprintf("api server error: %v", err))
	}

	numtsigs, tsigSecrets := tdns.ParseTsigKeys(&conf.Keys)
	if tdns.Globals.Debug {
		fmt.Printf("Parsed %d TSIG keys\n", numtsigs)
	}
	if numtsigs == 0 {
		fmt.Printf("No TSIG keys found in config. As TSIG is required for reporting, exiting.\n")
		tdns.Shutdowner(&conf, "No TSIG keys found in config. As TSIG is required for reporting, exiting.")
	}

	// Determine which servers to start based on config
	startNotify, startErrorChannel := activeReporters(viper.GetStringSlice("reporters.active"))

	var stopDNS func(context.Context) error

	// Start notify-only DNS server if configured
	if startNotify {
		notifyAddr := viper.GetString("reporters.notify.listen")
		if notifyAddr == "" {
			notifyAddr = ":5353"
		}
		var err error
		stopDNS, err = tdns.NotifyReporter(&conf, tsigSecrets, notifyAddr)
		if err != nil {
			tdns.Shutdowner(&conf, fmt.Sprintf("notify server: %v", err))
		}
		fmt.Printf("Started notify-only DNS server on %s\n", notifyAddr)
	}

	// Start full DNS engine if configured (for RFC9567 error channel reporting)
	if startErrorChannel {
		errorChannelAddr := viper.GetString("reporters.errorchannel.listen")
		if errorChannelAddr == "" {
			errorChannelAddr = ":53"
		}
		setErrorChannelListener(&conf, errorChannelAddr)
		if err := registerErrorChannelHandler(); err != nil {
			tdns.Shutdowner(&conf, fmt.Sprintf("error channel handler: %v", err))
		}

		// Start DnsEngine in a goroutine (it handles shutdown via context cancellation)
		go func() {
			fmt.Printf("Started DNS engine for error channel reporting (RFC9567) on %s\n", errorChannelAddr)
			if err := tdns.DnsEngine(ctx, &conf); err != nil {
				tdns.Shutdowner(&conf, fmt.Sprintf("error channel server: %v", err))
			}
		}()
	}

	// Run until SIGINT or SIGTERM, or until the API's stop command. Either
	// way ctx is cancelled, which stops the DNS engine, and MainLoop removes
	// the admin socket before it returns.
	conf.MainLoop(ctx, stop)

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if stopDNS != nil {
		_ = stopDNS(shutdownCtx)
	}
}
