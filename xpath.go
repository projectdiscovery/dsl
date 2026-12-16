package dsl

import (
	"errors"
	"fmt"
	"strings"

	"github.com/antchfx/htmlquery"
	"github.com/antchfx/xpath"
)

// maxXPathResults bounds memory for queries such as //* on a large page.
const maxXPathResults = 10000

var errXPathTooManyResults = errors.New("xpath query matched too many nodes")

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

	result := expr.Evaluate(htmlquery.CreateXPathNavigator(doc))
	iter, ok := result.(*xpath.NodeIterator)
	if !ok {
		return result, nil
	}

	var values []string
	for iter.MoveNext() {
		if len(values) == maxXPathResults {
			return nil, errXPathTooManyResults
		}
		values = append(values, iter.Current().Value())
	}
	return strings.Join(values, "\n"), nil
}

func registerXPathFunction() {
	MustAddFunction(NewWithPositionalArgs("xpath", 2, true, func(args ...interface{}) (interface{}, error) {
		return runXPath(toString(args[0]), toString(args[1]))
	}))
}
