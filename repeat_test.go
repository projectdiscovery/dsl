package dsl

import "testing"

func TestRepeatTooLarge(t *testing.T) {
	for _, expr := range []string{
		`repeat("ab", 4611686018427387904)`,
		`repeat("a", 9223372036854775806)`,
		`repeat("a", 1000000000)`,
	} {
		if _, err := EvalExpr(expr, nil); err == nil {
			t.Errorf("%s: expected an error", expr)
		}
	}
	got, err := EvalExpr(`repeat("ab", 3)`, nil)
	if err != nil || got != "ababab" {
		t.Errorf("repeat(ab, 3) = %v, %v", got, err)
	}
}
