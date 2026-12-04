package environment

import (
	"testing"

	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
)

func TestAnalyzeFlagsCodeLoadingVariables(t *testing.T) {
	entries := []procfs.EnvironmentEntry{
		{Name: "LD_PRELOAD", Value: "/tmp/inject.so"},
		{Name: "PATH", Value: ".:/usr/bin:/tmp"},
		{Name: "BASH_FUNC_x%%", Value: "() { echo hi; }"},
		{Name: "GITHUB_TOKEN", Value: "secret"},
		{Name: "NORMAL", Value: "value"},
	}
	variables := Analyze(entries, entries)
	byName := make(map[string]models.EnvironmentVariable)
	for _, variable := range variables {
		byName[variable.Name] = variable
	}
	if len(byName["LD_PRELOAD"].Findings) == 0 {
		t.Fatal("LD_PRELOAD was not flagged")
	}
	if len(byName["BASH_FUNC_x%%"].Findings) == 0 {
		t.Fatal("BASH_FUNC was not flagged")
	}
	if !byName["GITHUB_TOKEN"].Masked {
		t.Fatal("secret-looking variable was not masked")
	}
	if len(byName["PATH"].Findings) < 1 {
		t.Fatalf("PATH findings = %+v", byName["PATH"].Findings)
	}
	if len(byName["NORMAL"].Findings) != 0 {
		t.Fatalf("normal variable was flagged: %+v", byName["NORMAL"].Findings)
	}
}

func TestAnalyzeMarksParentDifferences(t *testing.T) {
	parent := []procfs.EnvironmentEntry{
		{Name: "A", Value: "1"},
		{Name: "B", Value: "2"},
	}
	child := []procfs.EnvironmentEntry{
		{Name: "A", Value: "changed"},
		{Name: "C", Value: "3"},
	}
	variables := Analyze(child, parent)
	if len(variables) != 2 {
		t.Fatalf("variables = %d", len(variables))
	}
	if !variables[0].Changed || !variables[0].PresentInParent {
		t.Fatalf("changed variable = %+v", variables[0])
	}
	if !variables[1].Added {
		t.Fatalf("added variable = %+v", variables[1])
	}
}
