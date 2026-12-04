package elf

import (
	"os"
	"testing"
)

func TestReadSystemExecutable(t *testing.T) {
	path := "/usr/bin/ls"
	if _, err := os.Stat(path); err != nil {
		t.Skip("system executable is not available")
	}
	reader := NewReader()
	metadata := reader.Read(path)
	if metadata.ParseError != "" {
		t.Fatalf("ParseError = %s", metadata.ParseError)
	}
	if metadata.ELFType == "" || metadata.Machine == "" {
		t.Fatalf("missing ELF type/machine: %+v", metadata)
	}
	if len(metadata.Needed) == 0 {
		t.Fatalf("expected dynamic dependencies: %+v", metadata)
	}
	cached := reader.Read(path)
	if cached.BuildID != metadata.BuildID || cached.SONAME != metadata.SONAME {
		t.Fatalf("cache returned different metadata")
	}
}
