package provider

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A catalog whose host answers 503 once is read, and a file it does not have is asked for once.
func TestTheCatalogIsAskedAgainWhenItsHostFails(t *testing.T) {
	var asked, missing atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			missing.Add(1)
			http.NotFound(w, r)
			return
		}
		if asked.Add(1) == 1 {
			http.Error(w, "down", http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := defaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/release": http.StatusOK, "/missing": http.StatusNotFound} {
		resp, err := c.Client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %s, want %d", path, resp.Status, want)
		}
	}
	if asked.Load() != 2 || missing.Load() != 1 {
		t.Errorf("asked %d times after a 503 and %d after a 404, want 2 and 1", asked.Load(), missing.Load())
	}
}
