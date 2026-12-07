package main

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAuthenticateUser(t *testing.T) {
	tests := []struct {
		name         string
		cookie       bool
		upstream     int
		body         string
		transportErr bool
		want         int
		wantNext     bool
	}{
		{name: "missing ID cookie", want: http.StatusUnauthorized},
		{name: "valid ID token", cookie: true, upstream: 200, body: `{"id":"user-id","email":"test@example.com","sign_in_id":""}`, want: http.StatusOK, wantNext: true},
		{name: "invalid or expired ID token", cookie: true, upstream: 401, body: `{}`, want: http.StatusUnauthorized},
		{name: "SaaSus failure", cookie: true, upstream: 500, body: `{}`, want: http.StatusBadGateway},
		{name: "unexpected SaaSus response", cookie: true, upstream: 403, body: `{}`, want: http.StatusBadGateway},
		{name: "network failure", cookie: true, transportErr: true, want: http.StatusBadGateway},
		{name: "malformed response", cookie: true, upstream: 200, body: `{`, want: http.StatusBadGateway},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Path != "/userinfo" || req.URL.Query().Get("token") != "id-token" {
					t.Fatalf("unexpected userinfo request")
				}
				if tc.transportErr {
					return nil, errors.New("network error")
				}
				return &http.Response{StatusCode: tc.upstream, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.body)), Request: req}, nil
			})}
			previous := authClient
			t.Cleanup(func() { authClient = previous })
			var err error
			authClient, err = authapi.NewClientWithResponses("https://example.test", authapi.WithHTTPClient(client))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
			if tc.cookie {
				req.AddCookie(&http.Cookie{Name: "id_token", Value: "id-token"})
			}
			rec := httptest.NewRecorder()
			ctx := echo.New().NewContext(req, rec)
			nextCalled := false
			err = authenticateUser(func(c echo.Context) error {
				nextCalled = true
				user, ok := c.Get(authenticatedUserKey).(authenticatedUser)
				if !ok || user.Info.Id != "user-id" || user.SignInID == nil || *user.SignInID != "" {
					t.Fatal("missing authenticated user")
				}
				return c.NoContent(http.StatusOK)
			})(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if rec.Code != tc.want || nextCalled != tc.wantNext {
				t.Fatalf("status %d / handler called %t; want %d / %t", rec.Code, nextCalled, tc.want, tc.wantNext)
			}
			if !tc.cookie && calls != 0 {
				t.Fatal("called SaaSus without an ID cookie")
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing no-store header")
			}
		})
	}
}
