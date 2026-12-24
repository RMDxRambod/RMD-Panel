package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPersianGuideIsServedInsideAdminNamespace(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.BuildHandler()
	guidePath := "/" + ws.AdminPath() + "/guide-fa.html"

	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, guidePath, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", guidePath, w.Code)
	}
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Errorf("guide Content-Type = %q, want HTML", got)
	}
	for _, want := range []string{"Active relay IPv4", "Public DoH URL", "example.com"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("offline guide is missing %q", want)
		}
	}

	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/guide-fa.html", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("guide at host root = %d, want 404", w.Code)
	}
}

// Retired classic bookmarks land on the React equivalent; classic
// assets below /dash/ are gone.
func TestClassicBookmarksRedirectToReact(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.BuildHandler()
	ap := "/" + ws.AdminPath()
	cases := map[string]string{
		"/dash":           "/ui/overview",
		"/dash/":          "/ui/overview",
		"/dash/home":      "/ui/overview",
		"/dash/clients":   "/ui/clients",
		"/dash/rules":     "/ui/policies",
		"/dash/policy":    "/ui/policies",
		"/dash/logs":      "/ui/logs",
		"/dash/stream":    "/ui/logs",
		"/dash/api":       "/ui/api",
		"/dash/settings":  "/ui/settings",
		"/dash/servers":   "/ui/servers",
		"/dash/resellers": "/ui/resellers",
		"/dash/guide":     "/ui/guide",
		"/dash/connect":   "/ui/guide",
		"/dash/login":     "/login",
	}
	for from, to := range cases {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, ap+from, nil))
		if w.Code != http.StatusFound || w.Header().Get("Location") != ap+to {
			t.Errorf("GET %s = %d Location %q, want 302 %s", ap+from, w.Code, w.Header().Get("Location"), ap+to)
		}
	}
	for _, gone := range []string{"/dash/js/app.js", "/dash/css/style.css", "/dash/index.html"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, ap+gone, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404 (classic asset removed)", ap+gone, w.Code)
		}
	}
}
