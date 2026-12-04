// Package app wires the GTK application, sampler, and detail service together.
package app

import (
	"context"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/cookiengineer/procexp/adapters/elf"
	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/bindings/gtk4"
	"github.com/cookiengineer/procexp/services/actions"
	"github.com/cookiengineer/procexp/services/details"
	"github.com/cookiengineer/procexp/services/filehistory"
	"github.com/cookiengineer/procexp/services/monitor"
	"github.com/cookiengineer/procexp/services/network"
	"github.com/cookiengineer/procexp/ui/mainwindow"
)

type Options struct {
	Interval time.Duration
	Debug    bool
}

func Run(args []string, options Options) int {
	level := slog.LevelInfo
	if options.Debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	reader, err := procfs.NewReader("/proc")
	if err != nil {
		logger.Error("cannot open procfs", "error", err)
		return 1
	}
	if options.Interval <= 0 {
		options.Interval = time.Second
	}
	config := monitor.DefaultConfig()
	config.Interval = options.Interval
	networkService := network.NewService(reader)
	fileTracker := filehistory.NewTracker()
	sampler := monitor.New(config, reader, networkService, fileTracker, logger)

	elfReader := elf.NewReader()
	detailService := details.NewService(reader, elfReader, fileTracker, networkService)
	actionService := actions.New(reader)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go sampler.Run(ctx)

	application := gtk4.ApplicationNew("io.github.cookiengineer.Procexp")
	var once sync.Once
	application.OnActivate(func() {
		once.Do(func() {
			window := mainwindow.New(application, sampler, detailService, actionService)
			window.Present()
		})
	})
	code := application.Run(args)
	cancel()
	return code
}
