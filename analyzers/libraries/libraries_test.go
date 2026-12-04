package libraries

import (
	"os"
	"testing"

	"github.com/cookiengineer/procexp/adapters/elf"
	"github.com/cookiengineer/procexp/adapters/procfs"
)

func TestBuildGroupsMapsAndReportsUnloadedDependencies(t *testing.T) {
	path := "/usr/bin/ls"
	if _, err := os.Stat(path); err != nil {
		t.Skip("system executable is not available")
	}
	regions := []procfs.MapRegion{
		{StartAddress: 0x400000, EndAddress: 0x401000, Permissions: "r-xp", Device: "08:02", Inode: 1, Path: path},
		{StartAddress: 0x401000, EndAddress: 0x402000, Permissions: "r--p", Device: "08:02", Inode: 1, Path: path},
	}
	graph := Build(regions, elf.NewReader())
	if len(graph.Modules) != 1 {
		t.Fatalf("modules = %d", len(graph.Modules))
	}
	if graph.Modules[0].MappingCount != 2 {
		t.Fatalf("mapping count = %d", graph.Modules[0].MappingCount)
	}
	if len(graph.Edges) == 0 {
		t.Fatal("expected DT_NEEDED edges")
	}
	unresolved := 0
	for _, edge := range graph.Edges {
		if !edge.Resolved {
			unresolved++
		}
	}
	if unresolved == 0 {
		t.Fatal("expected at least one unloaded dependency")
	}
}
