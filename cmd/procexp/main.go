package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/cookiengineer/procexp/ui/app"
)

var version = "dev"

func main() {
	interval := flag.Duration("interval", time.Second, "sampling interval")
	debug := flag.Bool("debug", false, "enable debug logging")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	gtkArguments := append([]string{os.Args[0]}, flag.Args()...)
	code := app.Run(gtkArguments, app.Options{Interval: *interval, Debug: *debug})
	os.Exit(code)
}
