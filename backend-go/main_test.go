package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
	"github.com/saasus-platform/saasus-sdk-go/generated/authapi"
)

func TestChallengeTransitions(t *testing.T) {
	for _, name := range []authapi.ChallengeName{"SOFTWARE_TOKEN_MFA", "EMAIL_OTP", "NEW_PASSWORD_REQUIRED", "UNSUPPORTED"} {
		t.Run(string(name), func(t *testing.T) {
			rec := httptest.NewRecorder()
			c := echo.New().NewContext(httptest.NewRequest(http.MethodPost, "/", nil), rec)
			session := "test-session"
			result := &authapi.RespondToSignInChallengeResponse{JSON200: &authapi.RespondToSignInChallengeResult{ChallengeName: &name, Session: &session}}
			if err := handleChallengeResult(c, result, "test-user"); err != nil {
				t.Fatal(err)
			}
			if name == "UNSUPPORTED" {
				if rec.Code != http.StatusBadGateway {
					t.Fatal(rec.Code)
				}
				return
			}
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), string(name)) || !strings.Contains(rec.Body.String(), "test-session") {
				t.Fatalf("unexpected response: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}
func TestMFARejectsUnsupportedChallenge(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mfa", strings.NewReader(`{"username":"user","session":"session","code":"123456","challenge_name":"PASSWORD_VERIFIER"}`))
	req.Header.Set("Content-Type", "application/json")
	if err := verifyMFA(echo.New().NewContext(req, rec)); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatal(rec.Code)
	}
}

func TestMFASettingsAvailability(t *testing.T) {
	cases := []struct {
		name, signIn   string
		dns, ses, want bool
	}{
		{"email user and configured domain", "", true, true, true},
		{"id user", "user1", true, true, false},
		{"ses unavailable", "", true, false, false},
		{"dns unavailable", "", false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/basic-info":
					fmt.Fprintf(w, `{"is_dns_validated":%t,"is_ses_sandbox_granted":%t}`, tc.dns, tc.ses)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			previous := authClient
			defer func() { authClient = previous }()
			var err error
			authClient, err = authapi.NewClientWithResponses(server.URL)
			if err != nil {
				t.Fatal(err)
			}
			c := echo.New().NewContext(httptest.NewRequest(http.MethodPost, "/", nil), httptest.NewRecorder())
			got, _ := mfaEmailAvailability(c, &tc.signIn)
			if got != tc.want {
				t.Fatalf("availability = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMFAMutationOrigin(t *testing.T) {
	for _, tc := range []struct {
		origin string
		want   bool
	}{{"http://localhost:3000", true}, {"https://evil.example", false}, {"", false}} {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/mfa/setup", nil)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", tc.origin)
		if got := allowCookieMutation(echo.New().NewContext(req, httptest.NewRecorder())); got != tc.want {
			t.Errorf("origin %q: got %v", tc.origin, got)
		}
	}
}
