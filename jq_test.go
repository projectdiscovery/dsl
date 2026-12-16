package dsl

import (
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

	_, err = runJQ(`not json`, ".a")
	require.ErrorContains(t, err, "invalid json input")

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
