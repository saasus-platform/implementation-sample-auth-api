package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/client"
	"github.com/saasus-platform/saasus-sdk-go/ctxlib"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
)

func TestSaaSusContextPropagation(t *testing.T) {
	const trace = "abed1e18-908e-4cbb-9312-0a71637b8405"
	previous := authClient
	t.Cleanup(func() { authClient = previous })
	clientHTTP := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-SaaSus-Trace-Id") != trace || r.Header.Get("X-SaaSus-Referer") != "/sign-in" {
			t.Fatal("SaaSus request did not receive trace ID and page path")
		}
		if r.Context().Value(ctxlib.XSaaSusTraceIDKey) != trace {
			t.Fatal("request context was not retained")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"challenge_name":"PASSWORD_VERIFIER","challenge_parameters":{"SRP_B":"b","SALT":"a","SECRET_BLOCK":"block","POOL_NAME":"pool","USER_ID_FOR_SRP":"user"}}`)), Request: r}, nil
	})}
	var err error
	authClient, err = authapi.NewClientWithResponses("https://example.test", authapi.WithHTTPClient(clientHTTP), authapi.WithRequestEditorFn(func(ctx context.Context, req *http.Request) error {
		client.SetReferer(ctx, req)
		client.SetTraceID(ctx, req)
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/challenge", strings.NewReader(`{"username":"user","srp_a":"abc"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-SaaSus-Trace-Id", trace)
	req.Header.Set("X-SaaSus-Referer", "/sign-in")
	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)
	if err := propagateSaaSusContext(challenge)(c); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("challenge failed: %d, %v", rec.Code, err)
	}
}

func TestSaaSusContextRejectsInvalidHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-SaaSus-Trace-Id", "invalid")
	req.Header.Set("X-SaaSus-Referer", "/callback?code=secret")
	c := echo.New().NewContext(req, httptest.NewRecorder())
	if err := propagateSaaSusContext(func(c echo.Context) error {
		if c.Request().Header.Get("X-SaaSus-Trace-Id") != "" {
			t.Fatal("invalid trace ID was retained")
		}
		if c.Request().Context().Value(ctxlib.XSaaSusRefererKey) != nil {
			t.Fatal("query string was forwarded")
		}
		return nil
	})(c); err != nil {
		t.Fatal(err)
	}
}
