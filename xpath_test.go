package dsl

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

const xpathPage = `<html><head><title>Jenkins Dashboard</title>
<meta name="generator" content="WordPress 6.4"></head>
<body><ul><li>one</li><li>two</li></ul></body></html>`

func TestXPath(t *testing.T) {
	tests := map[string]interface{}{
		"//title":                            "Jenkins Dashboard",
		"//meta[@name='generator']/@content": "WordPress 6.4",
		"//li":                               "one\ntwo",
		"//missing":                          "",
		"count(//li)":                        float64(2),
		"string(//li[2])":                    "two",
		"boolean(//title)":                   true,
	}
	for query, want := range tests {
		got, err := runXPath(xpathPage, query)
		require.NoError(t, err, query)
		require.Equal(t, want, got, query)
	}
}

func TestXPathInDSL(t *testing.T) {
	require.Equal(t, true, evaluateExpression(t, `contains(xpath('<title>Grafana</title>', "//title"), "Grafana")`))
	require.Equal(t, true, evaluateExpression(t, `xpath('<a href="/x">x</a><a>y</a>', "count(//a[@href])") == 1`))
}

func TestXPathErrors(t *testing.T) {
	_, err := runXPath(xpathPage, "//title[")
	require.ErrorContains(t, err, "invalid xpath query")

	_, err = runXPath(strings.Repeat("<p></p>", maxXPathResults+1), "//p")
	require.ErrorIs(t, err, errXPathTooManyResults)

	// Few nodes, but each nested div repeats the text of everything inside it.
	const depth = 100
	text := strings.Repeat("x", maxXPathResultBytes/depth*2)
	nested := strings.Repeat("<div>", depth) + text + strings.Repeat("</div>", depth)
	for _, query := range []string{
		"//div",
		// String functions read every node's value, then return one string.
		"string-join(//div, ' ')",
		// So do predicates, even when the result is a number.
		"count(//div[contains(., 'y')])",
		// Predicates run inside MoveNext, so the budget can run out mid-loop.
		"//div[contains(., 'y')]",
		"//div[contains(., 'x')]",
	} {
		_, err = runXPath(nested, query)
		require.ErrorIs(t, err, errXPathTooManyResults, query)
	}
}

// nuclei evaluates templates concurrently, so the same query runs on many
// goroutines at once.
func TestXPathConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			page := fmt.Sprintf("<ul>%s</ul>", strings.Repeat("<li>x</li>", i+1))
			got, err := runXPath(page, "count(//li)")
			require.NoError(t, err)
			require.Equal(t, float64(i+1), got)
		}(i)
	}
	wg.Wait()
}
