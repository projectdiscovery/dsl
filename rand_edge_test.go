package dsl

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRandSeqEmptyCharsetAndNegativeLength(t *testing.T) {
	require.NotPanics(t, func() { require.Equal(t, "", RandSeq("", 5)) })
	require.NotPanics(t, func() { require.Equal(t, "", RandSeq("abc", -1)) })
}

func TestRandDslEmptyCharsetAndNegativeLength(t *testing.T) {
	for _, expr := range []string{
		`rand_text_alpha(-1)`,
		`rand_text_numeric(4, "0123456789")`,
		`rand_text_alpha(3, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")`,
	} {
		require.NotPanics(t, func() {
			got, err := EvalExpr(expr, map[string]interface{}{})
			require.NoError(t, err, expr)
			require.Equal(t, "", got, expr)
		}, expr)
	}
}
