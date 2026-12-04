// Package libraries turns mapped files and ELF metadata into a dependency view.
package libraries

import (
	"path/filepath"
	"sort"
	"strings"

	"github.com/cookiengineer/procexp/adapters/elf"
	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
)

type moduleKey struct {
	Device string
	Inode  uint64
	Path   string
}

// Build groups map regions into loaded modules and resolves DT_NEEDED edges.
// It never executes a library or the dynamic linker.
func Build(regions []procfs.MapRegion, reader *elf.Reader) models.LibraryGraph {
	graph := models.LibraryGraph{Available: true, Reverse: make(map[string][]string)}
	groups := make(map[moduleKey]*models.ModuleInfo)
	for _, region := range regions {
		if region.Path == "" || strings.HasPrefix(region.Path, "[") {
			continue
		}
		key := moduleKey{Device: region.Device, Inode: region.Inode, Path: region.Path}
		module, ok := groups[key]
		if !ok {
			module = &models.ModuleInfo{
				Path:    region.Path,
				Name:    filepath.Base(region.Path),
				Inode:   region.Inode,
				Device:  region.Device,
				Deleted: region.Deleted,
				Loaded:  true,
			}
			metadata := reader.Read(region.Path)
			module.BuildID = metadata.BuildID
			module.SONAME = metadata.SONAME
			module.ELFType = metadata.ELFType
			module.ELFMachine = metadata.Machine
			module.Interpreter = metadata.Interpreter
			module.ParseError = metadata.ParseError
			groups[key] = module
		}
		module.SizeBytes += region.EndAddress - region.StartAddress
		module.MappingCount++
	}

	modules := make([]models.ModuleInfo, 0, len(groups))
	for _, module := range groups {
		modules = append(modules, *module)
	}
	sort.SliceStable(modules, func(left, right int) bool {
		return strings.ToLower(modules[left].Name) < strings.ToLower(modules[right].Name)
	})
	graph.Modules = modules

	byName := make(map[string]string)
	for _, module := range modules {
		byName[module.Name] = module.Path
		byName[module.Path] = module.Path
		if module.SONAME != "" {
			byName[module.SONAME] = module.Path
		}
	}

	seenEdges := make(map[string]bool)
	for _, module := range modules {
		metadata := reader.Read(module.Path)
		for _, needed := range metadata.Needed {
			target, resolved := byName[needed]
			edge := models.DependencyEdge{
				From:     module.Path,
				To:       needed,
				Kind:     models.DependencyDeclared,
				Resolved: resolved,
			}
			if resolved {
				edge.To = target
				graph.Reverse[target] = append(graph.Reverse[target], module.Path)
			} else {
				edge.Reason = "not present in the process's mapped modules"
			}
			edgeKey := edge.From + "\x00" + edge.To + "\x00" + string(edge.Kind)
			if seenEdges[edgeKey] {
				continue
			}
			seenEdges[edgeKey] = true
			graph.Edges = append(graph.Edges, edge)
		}
	}
	sort.SliceStable(graph.Edges, func(left, right int) bool {
		if graph.Edges[left].From != graph.Edges[right].From {
			return graph.Edges[left].From < graph.Edges[right].From
		}
		return graph.Edges[left].To < graph.Edges[right].To
	})
	return graph
}
