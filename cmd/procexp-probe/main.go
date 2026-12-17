package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
	"github.com/cookiengineer/procexp/services/filehistory"
	"github.com/cookiengineer/procexp/services/monitor"
	"github.com/cookiengineer/procexp/services/network"
	"github.com/cookiengineer/procexp/services/remote/agent"
)

var version = "dev"

func main() {
	interval := flag.Duration("interval", time.Second, "sampling interval")
	once := flag.Bool("once", false, "sample once and exit")
	limit := flag.Int("limit", 25, "number of processes to print")
	agentMode := flag.Bool("agent", false, "run the remote probe protocol on stdin/stdout")
	flag.Parse()

	if *agentMode {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
		if err := agent.Run(ctx, os.Stdin, os.Stdout, agent.Options{
			Interval: *interval,
			Version:  version,
			Logger:   logger,
		}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	reader, err := procfs.NewReader("/proc")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	networkService := network.NewService(reader)
	fileTracker := filehistory.NewTracker()
	sampler := monitor.New(monitor.DefaultConfig(), reader, networkService, fileTracker, logger)
	sampler.SampleOnce()
	if !*once {
		time.Sleep(*interval)
		sampler.SampleOnce()
	}
	snapshot := sampler.Snapshot()
	records := make([]models.ProcessRecord, 0, len(snapshot.Processes))
	for _, record := range snapshot.Processes {
		records = append(records, record)
	}
	sort.SliceStable(records, func(left, right int) bool {
		return records[left].CPU.Percent > records[right].CPU.Percent
	})
	fmt.Printf("sampled %s processes=%d threads=%d cpu=%.1f%% mem=%s/%s\n",
		snapshot.SampledAt.Format(time.TimeOnly),
		snapshot.System.ProcessCount,
		snapshot.System.ThreadCount,
		snapshot.System.CPU.Percent,
		models.FormatBytes(snapshot.System.Memory.UsedBytes),
		models.FormatBytes(snapshot.System.Memory.TotalBytes),
	)
	fmt.Printf("%7s %8s %8s %6s %8s %8s %10s %10s %10s %s\n", "PID", "USER", "STATE", "CPU%", "RSS", "THREADS", "NET RX", "NET TX", "STARTED", "NAME")
	for index, record := range records {
		if index >= *limit {
			break
		}
		fmt.Printf("%7d %8s %8s %6.1f %8s %8d %10s %10s %10s %s\n",
			record.Identity.PID,
			record.UserName,
			record.State,
			record.CPU.Percent,
			models.FormatBytes(record.Memory.ResidentBytes),
			record.ThreadCount,
			models.FormatBytesPerSecond(record.Network.ReceivePerSecond),
			models.FormatBytesPerSecond(record.Network.SendPerSecond),
			record.StartedAt.Format("15:04:05"),
			record.Name,
		)
	}
}
