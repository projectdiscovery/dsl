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
