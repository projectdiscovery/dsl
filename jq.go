package dsl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/itchyny/gojq"
	"github.com/projectdiscovery/gcache"
)

// jq can loop forever (repeat, recurse, range without a bound), and the query
// runs once per response, so a bad query must not stall a scan.
//
// Neither limit bounds a single step: gojq checks the context between
// opcodes, so one operation such as `"x" * 2147483646` (2 GiB) or
// `null | .[536870911] = 1` (8 GiB) allocates before the timeout can act.
// Queries come from the template, not the scanned response, so this is the
// same trust a template already needs for anything else it runs.
const (
	jqTimeout = time.Second
	// maxJQResults bounds memory for queries that emit values without end.
	maxJQResults = 10000
	// maxExactFloat is the largest integer a float64 holds exactly (2^53).
	maxExactFloat = 1 << 53
)

var (
	errJQTooManyResults = errors.New("jq query produced too many results")

	// compiledJQCache: templates reuse a handful of queries against many
	// bodies, and a compiled *gojq.Code is safe for concurrent use.
	compiledJQCache = gcache.New[string, *gojq.Code](DefaultCacheSize).LRU().Build()
)

// compileJQ parses and compiles query, reusing an earlier compilation. No
// environment loader is passed, so $ENV and env stay empty and a template
// cannot read the scanner's environment.
func compileJQ(query string) (*gojq.Code, error) {
	if code, err := compiledJQCache.GetIFPresent(query); err == nil {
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
	_ = compiledJQCache.Set(query, code)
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

	document, err := decodeJSON(input)
	if err != nil {
		// The body comes from the scanned host, and most responses are not
		// JSON. ErrParsingArg is the error nuclei keeps quiet, so a template
		// run against HTML does not warn on every response.
		return nil, fmt.Errorf("%w: invalid json input: %w", ErrParsingArg, err)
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

// decodeJSON decodes input keeping integers exact: float64 rounds anything
// above 2^53, which corrupts extracted IDs. Numbers become the types gojq
// computes with (int, *big.Int, float64).
func decodeJSON(input string) (interface{}, error) {
	document, err := decodeJSONLiteral(input)
	if err != nil {
		return nil, err
	}
	return normalizeJSONNumbers(document), nil
}

// decodeJSONLiteral decodes a single JSON value of any type, keeping numbers
// as written (json.Number).
func decodeJSONLiteral(input string) (interface{}, error) {
	decoder := json.NewDecoder(strings.NewReader(input))
	decoder.UseNumber()
	var document interface{}
	if err := decoder.Decode(&document); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the JSON value")
	}
	return document, nil
}

func normalizeJSONNumbers(value interface{}) interface{} {
	switch v := value.(type) {
	case json.Number:
		if i, err := strconv.Atoi(v.String()); err == nil {
			return i
		}
		if !strings.ContainsAny(v.String(), ".eE") {
			if i, ok := new(big.Int).SetString(v.String(), 10); ok {
				return i
			}
		}
		f, _ := v.Float64()
		return f
	case map[string]interface{}:
		for key, item := range v {
			v[key] = normalizeJSONNumbers(item)
		}
	case []interface{}:
		for i, item := range v {
			v[i] = normalizeJSONNumbers(item)
		}
	}
	return value
}

// jqValue converts one gojq result into a DSL value. DSL arithmetic and
// comparisons work on float64, so integers become float64 while that is
// exact and a decimal string beyond it.
func jqValue(value interface{}) (interface{}, error) {
	switch v := value.(type) {
	case nil, string, bool, float64:
		return v, nil
	case int:
		return exactIntValue(int64(v), strconv.Itoa(v)), nil
	case *big.Int:
		// 32-bit targets get these for anything past int32.
		if !v.IsInt64() {
			return v.String(), nil
		}
		return exactIntValue(v.Int64(), v.String()), nil
	case map[string]interface{}, []interface{}:
		encoded, err := gojq.Marshal(v)
		if err != nil {
			return nil, err
		}
		return string(encoded), nil
	default:
		return fmt.Sprint(v), nil
	}
}

func exactIntValue(v int64, decimal string) interface{} {
	if v > maxExactFloat || v < -maxExactFloat {
		return decimal
	}
	return float64(v)
}

func registerJQFunction() {
	MustAddFunction(NewWithPositionalArgs("jq", 2, true, func(args ...interface{}) (interface{}, error) {
		return runJQ(toString(args[0]), toString(args[1]))
	}))
}
