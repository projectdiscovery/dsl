package dsl

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGeneratedLengthTooLarge(t *testing.T) {
	for _, expr := range []string{
		`rand_base(1000000000000000000)`,
		`rand_base(1000000000, "ab")`,
		`rand_text_alphanumeric(1000000000000000000)`,
		`rand_text_alpha(1000000000000000000)`,
		`rand_text_numeric(1000000000000000000)`,
		`padding("a", "b", 1000000000000000000, "prefix")`,
		`padding("a", "b", 1000000000, "suffix")`,
	} {
		require.NotPanics(t, func() {
			_, err := EvalExpr(expr, map[string]interface{}{})
			require.Error(t, err, expr)
		}, expr)
	}
}

func TestGeneratedLengthWithinLimit(t *testing.T) {
	for expr, wantLen := range map[string]int{
		`rand_base(8)`:                   8,
		`rand_text_alphanumeric(8)`:      8,
		`rand_text_alpha(8)`:             8,
		`rand_text_numeric(8)`:           8,
		`padding("a", "b", 8, "prefix")`: 8,
	} {
		got, err := EvalExpr(expr, map[string]interface{}{})
		require.NoError(t, err, expr)
		require.Len(t, got, wantLen, expr)
	}
}
