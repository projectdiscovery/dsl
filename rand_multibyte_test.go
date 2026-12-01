package dsl

import (
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestRandMultibyteCharset(t *testing.T) {
	out := RandSeq("é", 8)
	require.True(t, utf8.ValidString(out))
	require.Equal(t, "éééééééé", out)

	got, err := EvalExpr(`rand_char("é")`, map[string]interface{}{})
	require.NoError(t, err)
	require.Equal(t, "é", got)

	got, err = EvalExpr(`rand_base(4, "日本")`, map[string]interface{}{})
	require.NoError(t, err)
	require.Equal(t, 4, utf8.RuneCountInString(got.(string)))
}
