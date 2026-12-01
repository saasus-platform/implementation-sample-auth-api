package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v4"
)

func TestValidatePostRequest(t *testing.T) {
	for _, tc := range []struct {
		name, env, configured, method, origin, contentType string
		want                                               int
	}{
		{"local frontend", "local", "", "POST", "http://localhost:3000", "application/json", 204},
		{"configured frontend", "production", "https://app.example.com", "POST", "https://app.example.com", "application/json; charset=utf-8", 204},
		{"localhost denied in production", "production", "https://app.example.com", "POST", "http://localhost:3000", "application/json", 403},
		{"unexpected origin", "local", "", "POST", "https://evil.example", "application/json", 403},
		{"missing origin", "local", "", "POST", "", "application/json", 403},
		{"wrong content type", "local", "", "POST", "http://localhost:3000", "application/jsonp", 403},
		{"get without origin", "production", "", "GET", "", "", 204},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APP_ENV", tc.env)
			t.Setenv("APP_ORIGIN", tc.configured)
			e := echo.New()
			e.Use(validatePostRequest)
			e.Any("/", func(c echo.Context) error { return c.NoContent(http.StatusNoContent) })
			req := httptest.NewRequest(tc.method, "/", nil)
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Content-Type", tc.contentType)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
