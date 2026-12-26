/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// tdns-dogweb is dog, the DNS query tool, as a public web page.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gopkg.in/natefinch/lumberjack.v2"
)

// logDays is how long the log is kept, as the page says.
const logDays = 14

func main() {
	config := flag.String("config", "/etc/tdns/tdns-dogweb.yaml", "the config file")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *version {
		fmt.Println(appName, appVersion, appDate)
		return
	}
	if err := serve(*config); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", appName, err)
		os.Exit(1)
	}
}

func serve(path string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var w io.Writer = os.Stderr
	if cfg.LogFile != "" {
		// A new file each day, so that no line is older than logDays when
		// its file is deleted.
		lj := &lumberjack.Logger{Filename: cfg.LogFile, MaxAge: logDays - 1}
		defer lj.Close()
		go rotateDaily(ctx, lj)
		w = lj
	}
	logger := log.New(w, "", log.LstdFlags)
	// The libraries' own logging may have names in it, and the log must not.
	log.SetOutput(io.Discard)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           newServer(cfg, logger).handler(),
		ErrorLog:          logger,
		MaxHeaderBytes:    16 << 10,
		ReadHeaderTimeout: 5 * time.Second,
		// Longer than a command may take: when it passes, a command that
		// is running is cancelled.
		ReadTimeout:  time.Duration(cfg.Limits.Seconds+10) * time.Second,
		WriteTimeout: time.Duration(cfg.Limits.Seconds+15) * time.Second,
	}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	logger.Printf("%s %s listens on %s for %s", appName, appVersion, cfg.Listen, cfg.PublicURL)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

func rotateDaily(ctx context.Context, lj *lumberjack.Logger) {
	for {
		// At the start, too: the program may have been down for days.
		_ = lj.Rotate()
		now := time.Now()
		midnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, now.Location())
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(midnight)):
		}
	}
}
