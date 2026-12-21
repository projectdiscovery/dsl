package dsl

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The README function table is written by hand, so this catches helpers that
// are added without a row, or rows left behind for removed helpers.
func TestReadmeDocumentsEveryHelper(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	require.NoError(t, err)

	documented := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\|\s*([a-z0-9_]+)\(`).FindAllStringSubmatch(string(readme), -1) {
		documented[m[1]] = true
	}

	// DefaultHelperFunctions is built at init, before tests register their own
	// helpers. It also holds an underscore-free alias of every name.
	registered := map[string]bool{}
	for name := range DefaultHelperFunctions {
		if strings.Contains(name, "_") {
			registered[name] = true
		}
	}
	for name := range DefaultHelperFunctions {
		if !strings.Contains(name, "_") && !isUnderscoreAlias(name) {
			registered[name] = true
		}
	}

	var undocumented, unknown []string
	for name := range registered {
		if !documented[name] {
			undocumented = append(undocumented, name)
		}
	}
	for name := range documented {
		if !registered[name] {
			unknown = append(unknown, name)
		}
	}
	require.Empty(t, undocumented, "helpers with no row in the README function table")
	require.Empty(t, unknown, "README rows for names that are not helpers")
}

func isUnderscoreAlias(name string) bool {
	for other := range DefaultHelperFunctions {
		if other != name && strings.ReplaceAll(other, "_", "") == name {
			return true
		}
	}
	return false
}
