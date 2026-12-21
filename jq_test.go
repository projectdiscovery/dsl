package dsl

import (
	"math/big"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestJQ(t *testing.T) {
	const body = `{"name":"nginx","version":"1.25.3","admin":true,"port":8080,"meta":null,"tags":["a","b"],"cfg":{"debug":false}}`
	tests := map[string]interface{}{
		".name":                      "nginx",
		".port":                      float64(8080),
		".port + 1":                  float64(8081),
		".admin":                     true,
		".meta":                      nil,
		".missing":                   nil,
		".tags":                      `["a","b"]`,
		".cfg":                       `{"debug":false}`,
		".tags[]":                    "a\nb",
		".tags | length":             float64(2),
		`.tags[] | select(. == "z")`: "",
	}
	for query, want := range tests {
		got, err := runJQ(body, query)
		require.NoError(t, err, query)
		require.Equal(t, want, got, query)
	}
}

func TestJQInDSL(t *testing.T) {
	require.Equal(t, true, evaluateExpression(t, `jq('{"version":"1.2"}', ".version") == "1.2"`))
	require.Equal(t, true, evaluateExpression(t, `jq('{"users":[1,2,3]}', ".users | length") > 2`))
}

func TestJQErrors(t *testing.T) {
	_, err := runJQ(`{"a":1}`, ".a |")
	require.ErrorContains(t, err, "invalid jq query")

	// A non-JSON body is routine (HTML pages, empty bodies), so it must carry
	// ErrParsingArg, whose message nuclei matches to keep the error quiet.
	for _, body := range []string{`not json`, `<html></html>`, ``, `{"a":1} trailing`} {
		_, err = runJQ(body, ".a")
		require.ErrorIs(t, err, ErrParsingArg, body)
		require.ErrorContains(t, err, "error parsing argument value", body)
	}

	_, err = runJQ(`{"a":1}`, `error("boom")`)
	require.ErrorContains(t, err, "boom")
}

// A query that never finishes must not stall the caller.
func TestJQStopsRunawayQueries(t *testing.T) {
	_, err := runJQ(`{}`, `def f: f; f`)
	require.Error(t, err)

	_, err = runJQ(`{}`, `repeat(1)`)
	require.ErrorIs(t, err, errJQTooManyResults)
}

// Templates come from third parties, so a query must not read the scanner's
// environment, where API keys commonly live.
func TestJQCannotReadEnvironment(t *testing.T) {
	t.Setenv("DSL_JQ_SECRET", "s3cret")
	require.NotEmpty(t, os.Getenv("DSL_JQ_SECRET"))

	got, err := runJQ(`{}`, `$ENV.DSL_JQ_SECRET`)
	require.NoError(t, err)
	require.Nil(t, got)

	got, err = runJQ(`{}`, `env | length`)
	require.NoError(t, err)
	require.Equal(t, float64(0), got)
}

// Integers above 2^53 are rounded by float64, which corrupts extracted IDs.
func TestJQKeepsLargeIntegersExact(t *testing.T) {
	const body = `{"id":1234567890123456789,"big":123456789012345678901234567890,"neg":-9007199254740993,"small":42,"ratio":0.5}`
	tests := map[string]interface{}{
		".id":            "1234567890123456789",
		".big":           "123456789012345678901234567890",
		".neg":           "-9007199254740993",
		".small":         float64(42),
		".small + 1":     float64(43),
		".ratio":         0.5,
		".id | tostring": "1234567890123456789",
	}
	for query, want := range tests {
		got, err := runJQ(body, query)
		require.NoError(t, err, query)
		require.Equal(t, want, got, query)
	}
}

// On 32-bit targets, integers past int32 arrive as *big.Int, and they must
// convert the same way they do from int on 64-bit targets.
func TestJQValueTreatsBigIntLikeInt(t *testing.T) {
	tests := map[string]interface{}{
		"3000000000":            float64(3000000000),
		"-3000000000":           float64(-3000000000),
		"9007199254740992":      float64(9007199254740992),
		"9007199254740993":      "9007199254740993",
		"-9007199254740993":     "-9007199254740993",
		"123456789012345678901": "123456789012345678901",
	}
	for input, want := range tests {
		n, ok := new(big.Int).SetString(input, 10)
		require.True(t, ok, input)
		got, err := jqValue(n)
		require.NoError(t, err, input)
		require.Equal(t, want, got, input)
	}
}
