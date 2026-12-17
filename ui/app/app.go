// Package app wires the GTK application, sampler, and detail service together.
package app

import (
	"context"
	"fmt"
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
	"github.com/cookiengineer/procexp/services/remote"
	"github.com/cookiengineer/procexp/ui/mainwindow"
)

type Options struct {
	Interval     time.Duration
	Debug        bool
	SSH          string
	IdentityFile string
	KnownHosts   string
}

func Run(args []string, options Options) int {
	level := slog.LevelInfo
	if options.Debug {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	if options.Interval <= 0 {
		options.Interval = time.Second
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	application := gtk4.ApplicationNew("io.github.cookiengineer.Procexp")
	var once sync.Once
	var remoteClient *remote.Client
	var clientMu sync.Mutex

	if options.SSH == "" {
		reader, err := procfs.NewReader("/proc")
		if err != nil {
			logger.Error("cannot open procfs", "error", err)
			return 1
		}
		config := monitor.DefaultConfig()
		config.Interval = options.Interval
		networkService := network.NewService(reader)
		fileTracker := filehistory.NewTracker()
		sampler := monitor.New(config, reader, networkService, fileTracker, logger)
		elfReader := elf.NewReader()
		detailService := details.NewService(reader, elfReader, fileTracker, networkService)
		actionService := actions.New(reader)
		go sampler.Run(ctx)

		application.OnActivate(func() {
			once.Do(func() {
				window := mainwindow.New(application, sampler, detailService, actionService, "")
				window.Present()
			})
		})
	} else {
		application.OnActivate(func() {
			once.Do(func() {
				connectWindow := showConnectingWindow(application, options.SSH)
				prompter := &gtkPrompter{parent: connectWindow}
				go func() {
					client, err := remote.Connect(ctx, remote.ConnectOptions{
						Target:       options.SSH,
						IdentityFile: options.IdentityFile,
						KnownHosts:   options.KnownHosts,
						Interval:     options.Interval,
						Prompter:     prompter,
						Logger:       logger,
					})
					gtk4.IdleAdd(func() {
						connectWindow.Destroy()
						if err != nil {
							showErrorWindow(application, fmt.Sprintf("Cannot connect to %s", options.SSH), err)
							return
						}
						clientMu.Lock()
						remoteClient = client
						clientMu.Unlock()
						window := mainwindow.New(application, client, client, client, client.Target())
						window.Present()
					})
				}()
			})
		})
	}

	code := application.Run(args)
	cancel()
	clientMu.Lock()
	if remoteClient != nil {
		_ = remoteClient.Close()
	}
	clientMu.Unlock()
	return code
}

func showConnectingWindow(application *gtk4.Application, target string) *gtk4.Window {
	window := gtk4.ApplicationWindowNew(application)
	window.SetTitle("Process Explorer — connecting")
	window.SetDefaultSize(440, 150)
	box := gtk4.BoxNew(gtk4.OrientationVertical, 12)
	box.SetMarginStart(18)
	box.SetMarginEnd(18)
	box.SetMarginTop(18)
	box.SetMarginBottom(18)
	label := gtk4.LabelNew(fmt.Sprintf("Connecting to %s via SSH…", target))
	label.SetXAlign(0)
	label.SetWrap(true)
	box.Append(&label.Widget)
	spinner := gtk4.SpinnerNew()
	spinner.SetSizeRequest(28, 28)
	spinner.Start()
	box.Append(&spinner.Widget)
	window.SetChild(&box.Widget)
	window.Present()
	return window
}

func showErrorWindow(application *gtk4.Application, title string, connectErr error) {
	window := gtk4.ApplicationWindowNew(application)
	window.SetTitle(title)
	window.SetDefaultSize(520, 220)
	box := gtk4.BoxNew(gtk4.OrientationVertical, 12)
	box.SetMarginStart(18)
	box.SetMarginEnd(18)
	box.SetMarginTop(18)
	box.SetMarginBottom(18)
	heading := gtk4.LabelNew(title)
	heading.SetXAlign(0)
	box.Append(&heading.Widget)
	message := gtk4.LabelNew(connectErr.Error())
	message.SetWrap(true)
	message.SetXAlign(0)
	box.Append(&message.Widget)
	closeButton := gtk4.ButtonNewWithLabel("Close")
	closeButton.OnClicked(func() { window.Close() })
	box.Append(&closeButton.Widget)
	window.SetChild(&box.Widget)
	window.Present()
}
