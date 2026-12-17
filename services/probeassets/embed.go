// Package probeassets embeds the statically built remote probe binaries that
// procexp uploads to /tmp on a remote Linux host.
package probeassets

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"runtime"
	"strings"
)

//go:embed binaries
var files embed.FS

// Name returns the embedded binary filename for a Linux architecture.
func Name(arch string) string {
	return "probe-linux-" + arch
}

// Find returns the probe bytes and their SHA-256 for the requested GOOS/GOARCH.
func Find(goos, arch string) ([]byte, string, error) {
	if goos != "linux" {
		return nil, "", fmt.Errorf("remote operating system %q is not supported (linux only)", goos)
	}
	switch arch {
	case "amd64", "arm64", "386", "arm":
	default:
		return nil, "", fmt.Errorf("remote architecture %q is not supported", arch)
	}
	data, err := files.ReadFile("binaries/" + Name(arch))
	if err != nil {
		return nil, "", fmt.Errorf("probe binary for linux/%s is not embedded; run make probes before building: %w", arch, err)
	}
	if strings.TrimSpace(string(data)) == "placeholder" || len(data) < 1024 {
		return nil, "", fmt.Errorf("probe binary for linux/%s is missing; run make probes before building", arch)
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:]), nil
}

// SupportedArchitectures lists the architectures the build pipeline embeds.
func SupportedArchitectures() []string {
	return []string{"amd64", "arm64"}
}

// HostArch is the current client architecture.
func HostArch() string {
	return runtime.GOARCH
}
