package llm

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestClientCacheKeyIncludesAPIKey(t *testing.T) {
	withFreshClients(t)
	var mu sync.Mutex
	var auths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte(okBody("ok")))
	}))
	t.Cleanup(srv.Close)

	t.Setenv(envBaseURL, srv.URL+"/v1")
	t.Setenv(envProvider, "")
	t.Setenv(envAPIKey, "key-one")

	_, err := Query("hi", "m1")
	require.NoError(t, err)

	t.Setenv(envAPIKey, "key-two")
	_, err = Query("hi", "m1")
	require.NoError(t, err)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"Bearer key-one", "Bearer key-two"}, auths)
}

func TestClientReusedForSameKeyAndReplacedOnRotation(t *testing.T) {
	withFreshClients(t)
	t.Setenv(envBaseURL, "http://127.0.0.1:1/v1")
	t.Setenv(envProvider, "")
	t.Setenv(envAPIKey, "key-one")

	first, err := client("m1")
	require.NoError(t, err)
	again, err := client("m1")
	require.NoError(t, err)
	require.Same(t, first, again, "same key must reuse the memoized client")

	var latest = first
	for _, k := range []string{"key-two", "key-three", "key-four"} {
		t.Setenv(envAPIKey, k)
		c, err := client("m1")
		require.NoError(t, err)
		require.NotSame(t, latest, c)
		latest = c
	}

	clientsMu.Lock()
	defer clientsMu.Unlock()
	require.Len(t, clients, 1)
	for _, entry := range clients {
		require.Same(t, latest, entry.client, "rotated keys must replace the cached client")
		require.Equal(t, "key-four", string(entry.apiKey))
	}
}
