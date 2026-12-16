package dsl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/itchyny/gojq"
	"github.com/projectdiscovery/gcache"
)

const (
	// jq can loop forever (repeat, recurse, range without a bound), and the
	// query runs once per response, so a bad query must not stall a scan.
	jqTimeout = time.Second
	// maxJQResults bounds memory for queries that emit values without end.
	maxJQResults = 10000
)

var (
	errJQTooManyResults = errors.New("jq query produced too many results")

	// compiledJQCache mirrors compiledRegexCache: templates reuse a handful of
	// queries against many bodies, and a compiled *gojq.Code is safe for
	// concurrent use.
	compiledJQCache atomic.Pointer[gcache.Cache[string, *gojq.Code]]
)

func init() {
	cache := gcache.New[string, *gojq.Code](DefaultCacheSize).LRU().Build()
	compiledJQCache.Store(&cache)
}

// compileJQ parses and compiles query, reusing an earlier compilation. No
// environment loader is passed, so $ENV and env stay empty and a template
// cannot read the scanner's environment.
func compileJQ(query string) (*gojq.Code, error) {
	cache := compiledJQCache.Load()
	if code, err := (*cache).GetIFPresent(query); err == nil {
		return code, nil
	}

	parsed, err := gojq.Parse(query)
	if err != nil {
		return nil, fmt.Errorf("invalid jq query: %w", err)
	}
	code, err := gojq.Compile(parsed)
	if err != nil {
		return nil, fmt.Errorf("invalid jq query: %w", err)
	}
	_ = (*cache).Set(query, code)
	return code, nil
}

// runJQ evaluates query against the JSON document input.
//
// One result comes back as a native value (string, float64, bool, nil), or as
// compact JSON for objects and arrays, so matchers can compare it directly.
// Several results are joined with newlines the way `jq -r` prints them, and no
// result gives "".
func runJQ(input, query string) (interface{}, error) {
	code, err := compileJQ(query)
	if err != nil {
		return nil, err
	}

	var document interface{}
	if err := json.Unmarshal([]byte(input), &document); err != nil {
		return nil, fmt.Errorf("invalid json input: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), jqTimeout)
	defer cancel()

	var results []interface{}
	iter := code.RunWithContext(ctx, document)
	for {
		value, ok := iter.Next()
		if !ok {
			break
		}
		if err, isErr := value.(error); isErr {
			return nil, fmt.Errorf("jq: %w", err)
		}
		if len(results) == maxJQResults {
			return nil, errJQTooManyResults
		}
		results = append(results, value)
	}

	switch len(results) {
	case 0:
		return "", nil
	case 1:
		return jqValue(results[0])
	}

	lines := make([]string, len(results))
	for i, result := range results {
		value, err := jqValue(result)
		if err != nil {
			return nil, err
		}
		if value == nil {
			lines[i] = "null"
			continue
		}
		lines[i] = toString(value)
	}
	return strings.Join(lines, "\n"), nil
}

// jqValue converts one gojq result into a DSL value. gojq yields ints for
// whole numbers; DSL arithmetic and comparisons work on float64.
func jqValue(value interface{}) (interface{}, error) {
	switch v := value.(type) {
	case nil, string, bool, float64:
		return v, nil
	case int:
		return float64(v), nil
	case map[string]interface{}, []interface{}:
		encoded, err := gojq.Marshal(v)
		if err != nil {
			return nil, err
		}
		return string(encoded), nil
	default:
		// *big.Int for integers beyond int range.
		return fmt.Sprint(v), nil
	}
}

func registerJQFunction() {
	MustAddFunction(NewWithPositionalArgs("jq", 2, true, func(args ...interface{}) (interface{}, error) {
		return runJQ(toString(args[0]), toString(args[1]))
	}))
}
