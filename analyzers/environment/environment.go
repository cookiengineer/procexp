// Package environment contains pure heuristics for suspicious environment
// variables. It never reads procfs and never logs values.
package environment

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cookiengineer/procexp/adapters/procfs"
	"github.com/cookiengineer/procexp/models"
)

var sensitiveNameFragments = []string{
	"password", "passwd", "secret", "token", "api_key", "apikey", "api-key",
	"access_key", "private_key", "credential", "auth",
}

var codeLoadingVariables = map[string]struct {
	Severity models.EnvironmentSeverity
	Reason   string
}{
	"LD_PRELOAD":        {models.EnvironmentHigh, "preloads a shared object into the process"},
	"LD_AUDIT":          {models.EnvironmentHigh, "loads an audit library into the dynamic loader"},
	"GCONV_PATH":        {models.EnvironmentHigh, "changes where glibc looks for character conversion modules"},
	"LD_LIBRARY_PATH":   {models.EnvironmentWarning, "changes the dynamic library search path"},
	"LD_DEBUG":          {models.EnvironmentInfo, "enables dynamic loader diagnostics"},
	"LD_PROFILE":        {models.EnvironmentInfo, "enables dynamic loader profiling"},
	"PYTHONPATH":        {models.EnvironmentWarning, "changes Python's module search path"},
	"PYTHONHOME":        {models.EnvironmentWarning, "changes Python's runtime home"},
	"PERL5LIB":          {models.EnvironmentWarning, "changes Perl's module search path"},
	"RUBYLIB":           {models.EnvironmentWarning, "changes Ruby's library search path"},
	"NODE_PATH":         {models.EnvironmentWarning, "changes Node.js's module search path"},
	"NODE_OPTIONS":      {models.EnvironmentWarning, "passes code-loading options to Node.js"},
	"JAVA_TOOL_OPTIONS": {models.EnvironmentWarning, "passes options to the JVM"},
	"_JAVA_OPTIONS":     {models.EnvironmentWarning, "passes options to the JVM"},
	"BASH_ENV":          {models.EnvironmentWarning, "runs a file when Bash starts non-interactively"},
	"ENV":               {models.EnvironmentWarning, "runs a file when some shells start"},
	"PS4":               {models.EnvironmentWarning, "can execute command substitutions during shell tracing"},
	"IFS":               {models.EnvironmentWarning, "changes shell word splitting"},
	"SHELLOPTS":         {models.EnvironmentInfo, "changes shell behaviour"},
}

// Analyze builds the environment tab model from the process environment and,
// when readable, its parent's environment.
func Analyze(entries []procfs.EnvironmentEntry, parentEntries []procfs.EnvironmentEntry) []models.EnvironmentVariable {
	parentValues := make(map[string]string, len(parentEntries))
	for _, entry := range parentEntries {
		parentValues[entry.Name] = entry.Value
	}
	variables := make([]models.EnvironmentVariable, 0, len(entries))
	for _, entry := range entries {
		if entry.Name == "" {
			continue
		}
		variable := models.EnvironmentVariable{
			Name:  entry.Name,
			Value: entry.Value,
		}
		if parentValue, ok := parentValues[entry.Name]; ok {
			variable.PresentInParent = true
			variable.Changed = parentValue != entry.Value
		} else if len(parentEntries) > 0 {
			variable.Added = true
		}
		if isSensitiveName(entry.Name) {
			variable.Masked = true
		}
		variable.Findings = findingsFor(entry.Name, entry.Value)
		variables = append(variables, variable)
	}
	sort.SliceStable(variables, func(left, right int) bool {
		return variables[left].Name < variables[right].Name
	})
	return variables
}

func findingsFor(name, value string) []models.EnvironmentFinding {
	findings := make([]models.EnvironmentFinding, 0)
	if rule, ok := codeLoadingVariables[name]; ok {
		if value != "" {
			findings = append(findings, models.EnvironmentFinding{
				Name:     name,
				Severity: rule.Severity,
				Reason:   rule.Reason,
			})
		}
	}
	if strings.HasPrefix(name, "BASH_FUNC_") && strings.HasSuffix(name, "%%") {
		findings = append(findings, models.EnvironmentFinding{
			Name:     name,
			Severity: models.EnvironmentHigh,
			Reason:   "exported shell function; historically abused for Shellshock-style injection",
		})
	}
	if name == "PATH" {
		for _, finding := range inspectPath(value) {
			findings = append(findings, finding)
		}
	}
	return findings
}

func inspectPath(value string) []models.EnvironmentFinding {
	findings := make([]models.EnvironmentFinding, 0)
	seen := make(map[string]bool)
	for _, directory := range strings.Split(value, ":") {
		if directory == "" {
			directory = "."
		}
		if seen[directory] {
			continue
		}
		seen[directory] = true
		if !filepath.IsAbs(directory) {
			findings = append(findings, models.EnvironmentFinding{
				Name:     "PATH",
				Severity: models.EnvironmentWarning,
				Reason:   fmt.Sprintf("contains relative directory %q", directory),
			})
			continue
		}
		info, err := os.Stat(directory)
		if err != nil || !info.IsDir() {
			continue
		}
		if info.Mode().Perm()&0o002 != 0 && info.Mode()&os.ModeSticky == 0 {
			findings = append(findings, models.EnvironmentFinding{
				Name:     "PATH",
				Severity: models.EnvironmentWarning,
				Reason:   fmt.Sprintf("contains world-writable directory %q", directory),
			})
		}
	}
	return findings
}

func isSensitiveName(name string) bool {
	lower := strings.ToLower(name)
	for _, fragment := range sensitiveNameFragments {
		if strings.Contains(lower, fragment) {
			return true
		}
	}
	return false
}
