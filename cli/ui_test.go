package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUIServerCSRFAndState(t *testing.T) {
	srv := &uiServer{
		dataDir: t.TempDir(),
		csrf:    "test-csrf-token",
		html:    strings.ReplaceAll(uiHTML, "__CSRF_TOKEN__", "test-csrf-token"),
	}
	handler := srv.routes()

	// Root serves HTML with Obsidian/Emerald UI.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "MyMesh") {
		t.Fatalf("GET /: code=%d", rec.Code)
	}

	// API without CSRF token must be rejected.
	reqNoCSRF := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	recNoCSRF := httptest.NewRecorder()
	handler.ServeHTTP(recNoCSRF, reqNoCSRF)
	if recNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", recNoCSRF.Code)
	}

	// API with valid CSRF token returns enrolled=false JSON.
	reqOK := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	reqOK.Header.Set("X-CSRF-Token", "test-csrf-token")
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || !strings.Contains(recOK.Body.String(), `"enrolled":false`) {
		t.Fatalf("GET /api/state: code=%d body=%s", recOK.Code, recOK.Body.String())
	}
}
