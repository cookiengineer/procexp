// Package elf reads shared-object metadata without invoking the dynamic loader.
package elf

import (
	"debug/elf"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Metadata struct {
	Path        string
	Name        string
	SizeBytes   uint64
	BuildID     string
	SONAME      string
	ELFType     string
	Machine     string
	Interpreter string
	Needed      []string
	RPATH       string
	RUNPATH     string
	ParseError  string
}

type cacheEntry struct {
	Size    int64
	ModTime time.Time
	Data    Metadata
}

// Reader caches metadata by path, size, and modification time. The same libc
// is mapped by hundreds of processes, so parsing it once matters.
type Reader struct {
	mutex sync.RWMutex
	cache map[string]cacheEntry
}

func NewReader() *Reader {
	return &Reader{cache: make(map[string]cacheEntry)}
}

func (r *Reader) Read(path string) Metadata {
	path = strings.TrimSuffix(path, " (deleted)")
	info, err := os.Stat(path)
	if err != nil {
		return Metadata{Path: path, Name: filepath.Base(path), ParseError: err.Error()}
	}
	r.mutex.RLock()
	entry, ok := r.cache[path]
	r.mutex.RUnlock()
	if ok && entry.Size == info.Size() && entry.ModTime.Equal(info.ModTime()) {
		return entry.Data
	}
	metadata := readMetadata(path, info.Size())
	r.mutex.Lock()
	r.cache[path] = cacheEntry{Size: info.Size(), ModTime: info.ModTime(), Data: metadata}
	r.mutex.Unlock()
	return metadata
}

func readMetadata(path string, size int64) Metadata {
	metadata := Metadata{
		Path:      path,
		Name:      filepath.Base(path),
		SizeBytes: uint64(size),
	}
	file, err := elf.Open(path)
	if err != nil {
		metadata.ParseError = err.Error()
		return metadata
	}
	defer file.Close()
	metadata.ELFType = file.Type.String()
	metadata.Machine = file.Machine.String()
	if libraries, err := file.ImportedLibraries(); err == nil {
		metadata.Needed = libraries
	}
	metadata.SONAME = firstDynamicString(file, elf.DT_SONAME)
	metadata.RPATH = firstDynamicString(file, elf.DT_RPATH)
	metadata.RUNPATH = firstDynamicString(file, elf.DT_RUNPATH)
	metadata.BuildID = readBuildID(file)
	metadata.Interpreter = readInterpreter(file)
	return metadata
}

func firstDynamicString(file *elf.File, tag elf.DynTag) string {
	values, err := file.DynString(tag)
	if err != nil || len(values) == 0 {
		return ""
	}
	return values[0]
}

func readInterpreter(file *elf.File) string {
	for _, program := range file.Progs {
		if program.Type != elf.PT_INTERP {
			continue
		}
		data := make([]byte, program.Filesz)
		_, err := io.ReadFull(program.Open(), data)
		if err != nil {
			return ""
		}
		return strings.TrimRight(string(data), "\x00\n")
	}
	return ""
}

func readBuildID(file *elf.File) string {
	section := file.Section(".note.gnu.build-id")
	if section == nil {
		return ""
	}
	data, err := section.Data()
	if err != nil {
		return ""
	}
	if len(data) < 16 {
		return ""
	}
	byteOrder := file.ByteOrder
	nameSize := byteOrder.Uint32(data[0:4])
	descriptionSize := byteOrder.Uint32(data[4:8])
	typeID := byteOrder.Uint32(data[8:12])
	if typeID != 3 {
		return ""
	}
	nameEnd := 12 + int(nameSize)
	descriptionStart := nameEnd + ((4 - nameEnd%4) % 4)
	descriptionEnd := descriptionStart + int(descriptionSize)
	if descriptionStart < 0 || descriptionEnd > len(data) || descriptionStart >= descriptionEnd {
		return ""
	}
	return fmt.Sprintf("%x", data[descriptionStart:descriptionEnd])
}
