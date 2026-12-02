package dsl

import (
	"fmt"
	"sync"
	"testing"
)

func TestEvalExprConcurrent(t *testing.T) {
	engine, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				expr := fmt.Sprintf("a + %d", (i*200+j)%20)
				if _, err := engine.EvalExprFromCache(expr, map[string]interface{}{"a": 1}); err != nil {
					t.Error(err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestEvalExprDefaultEngineConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				expr := fmt.Sprintf("a * %d", (i*100+j)%10)
				if _, err := EvalExpr(expr, map[string]interface{}{"a": 2}); err != nil {
					t.Error(err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}
