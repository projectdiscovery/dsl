package dsl

import (
	"errors"
	"fmt"
	"strings"

	"github.com/antchfx/htmlquery"
	"github.com/antchfx/xpath"
)

// An element's value is the text of its whole subtree, so nested matches
// repeat the same text: //div over 100 nested divs reads 100 copies of the
// page, whether it returns them, joins them with string-join() or tests them
// in a predicate. The scanned host controls the body, so the node count and
// the total size of every value read are capped.
const (
	maxXPathResults     = 10000
	maxXPathResultBytes = 1 << 24
)

var errXPathTooManyResults = errors.New("xpath query result too large")

// runXPath evaluates query against the HTML document input.
//
// Scalar results (count(), string(), boolean()) come back as float64, string
// or bool. A node set comes back as the text of its nodes (an attribute's
// value, an element's inner text): one node as a string, several joined with
// newlines, none as "".
//
// Compiled expressions are not cached the way regexes are: xpath.Expr keeps
// iteration state in its query tree, so one compilation cannot be shared by
// concurrent callers.
func runXPath(input, query string) (interface{}, error) {
	expr, err := xpath.Compile(query)
	if err != nil {
		return nil, fmt.Errorf("invalid xpath query: %w", err)
	}
	doc, err := htmlquery.Parse(strings.NewReader(input))
	if err != nil {
		return nil, fmt.Errorf("invalid html input: %w", err)
	}

	budget := &xpathBudget{left: maxXPathResultBytes}
	result := expr.Evaluate(&budgetNavigator{NodeNavigator: htmlquery.CreateXPathNavigator(doc), budget: budget})
	iter, ok := result.(*xpath.NodeIterator)
	if !ok {
		if budget.exceeded {
			return nil, errXPathTooManyResults
		}
		return result, nil
	}

	var values []string
	for iter.MoveNext() {
		if len(values) == maxXPathResults {
			return nil, errXPathTooManyResults
		}
		values = append(values, iter.Current().Value())
	}
	// Predicates run inside MoveNext, so the budget can run out there too,
	// which ends the loop early instead of reaching a check inside it.
	if budget.exceeded {
		return nil, errXPathTooManyResults
	}
	return strings.Join(values, "\n"), nil
}

// xpathBudget is shared by every copy of one query's navigator.
type xpathBudget struct {
	left     int
	exceeded bool
}

// budgetNavigator charges each Value() to the query's budget. Once it runs
// out, Value() returns "" without reading the subtree, and runXPath reports
// the error, because Value() itself cannot return one.
type budgetNavigator struct {
	xpath.NodeNavigator
	budget *xpathBudget
}

func (n *budgetNavigator) Value() string {
	if n.budget.exceeded {
		return ""
	}
	value := n.NodeNavigator.Value()
	n.budget.left -= len(value)
	if n.budget.left < 0 {
		n.budget.exceeded = true
		return ""
	}
	return value
}

func (n *budgetNavigator) Copy() xpath.NodeNavigator {
	return &budgetNavigator{NodeNavigator: n.NodeNavigator.Copy(), budget: n.budget}
}

func (n *budgetNavigator) MoveTo(other xpath.NodeNavigator) bool {
	if o, ok := other.(*budgetNavigator); ok {
		other = o.NodeNavigator
	}
	return n.NodeNavigator.MoveTo(other)
}

// Identity below relies on htmlquery's navigator providing it.
var _ xpath.NodeIdentity = (*htmlquery.NodeNavigator)(nil)

// Identity forwards xpath's optional O(1) node identity, which it otherwise
// replaces with a walk to the root for every node it deduplicates.
func (n *budgetNavigator) Identity() uint64 {
	return n.NodeNavigator.(xpath.NodeIdentity).Identity()
}

func registerXPathFunction() {
	MustAddFunction(NewWithPositionalArgs("xpath", 2, true, func(args ...interface{}) (interface{}, error) {
		return runXPath(toString(args[0]), toString(args[1]))
	}))
}
