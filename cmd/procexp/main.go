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
	sshTarget := flag.String("ssh", "", "connect to a remote Linux host over SSH (user@host[:port])")
	identityFile := flag.String("identity", "", "SSH private key file")
	knownHosts := flag.String("known-hosts", "", "SSH known_hosts file")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	gtkArguments := append([]string{os.Args[0]}, flag.Args()...)
	code := app.Run(gtkArguments, app.Options{
		Interval:     *interval,
		Debug:        *debug,
		SSH:          *sshTarget,
		IdentityFile: *identityFile,
		KnownHosts:   *knownHosts,
	})
	os.Exit(code)
}
