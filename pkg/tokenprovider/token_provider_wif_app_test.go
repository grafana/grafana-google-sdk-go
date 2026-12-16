package tokenprovider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testWIFPoolProvider = "projects/1/locations/global/workloadIdentityPools/p/providers/prov"
	testWIFAudience     = "//iam.googleapis.com/" + testWIFPoolProvider
	testRouteScope      = "https://www.googleapis.com/auth/monitoring.read"
)

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// fakeWIFEndpoints is a fake identity provider, STS and IAM Credentials. The
// servers use TLS because the identity provider token URL must be https.
type fakeWIFEndpoints struct {
	idp, sts, iam *httptest.Server

	idpCalls atomic.Int32
	stsCalls atomic.Int32

	mu           sync.Mutex
	idpForm      url.Values
	idpBasicID   string
	idpBasicPass string
	stsForm      url.Values
	iamBody      map[string]any
}

func newFakeWIFEndpoints(t *testing.T) *fakeWIFEndpoints {
	t.Helper()
	f := &fakeWIFEndpoints{}
	f.idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.idpCalls.Add(1)
		require.NoError(t, r.ParseForm())
		f.mu.Lock()
		f.idpForm = r.PostForm
		f.idpBasicID, f.idpBasicPass, _ = r.BasicAuth()
		f.mu.Unlock()
		writeJSON(w, map[string]any{"access_token": "idp-app-jwt", "token_type": "Bearer", "expires_in": 3600})
	}))
	f.sts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.stsCalls.Add(1)
		require.NoError(t, r.ParseForm())
		f.mu.Lock()
		f.stsForm = r.PostForm
		f.mu.Unlock()
		writeJSON(w, map[string]any{"access_token": "federated-token", "token_type": "Bearer", "expires_in": 3600, "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"})
	}))
	f.iam = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer federated-token", r.Header.Get("Authorization"))
		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		f.mu.Lock()
		f.iamBody = body
		f.mu.Unlock()
		writeJSON(w, map[string]any{"accessToken": "impersonated-token", "expireTime": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	}))
	t.Cleanup(func() { f.idp.Close(); f.sts.Close(); f.iam.Close() })
	return f
}

func (f *fakeWIFEndpoints) config() Config {
	return Config{
		RoutePath:         "monitoring",
		RouteMethod:       "GET",
		DataSourceID:      1,
		DataSourceUpdated: time.Now(),
		Scopes:            []string{testRouteScope},
		WIFAppConfig: &WIFAppConfig{
			PoolProvider:    testWIFPoolProvider,
			IdpTokenURL:     f.idp.URL + "/oauth2/v2.0/token",
			IdpClientID:     "client-id",
			IdpClientSecret: "client-secret",
			IdpScopes:       []string{"api://app/.default"},
			// All httptest TLS servers share one certificate, so this client trusts all three.
			HTTPClient: f.idp.Client(),
			stsURL:     f.sts.URL,
		},
	}
}

func TestWIFAppAccessTokenProvider(t *testing.T) {
	t.Run("exchanges an application token at STS", func(t *testing.T) {
		f := newFakeWIFEndpoints(t)
		provider, err := NewWIFAppAccessTokenProvider(f.config())
		require.NoError(t, err)

		token, err := provider.GetAccessToken(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "federated-token", token)

		f.mu.Lock()
		defer f.mu.Unlock()
		assert.Equal(t, "client_credentials", f.idpForm.Get("grant_type"))
		// The client authenticates with HTTP Basic or in the body, depending on auto-detection.
		id, secret := f.idpBasicID, f.idpBasicPass
		if id == "" {
			id, secret = f.idpForm.Get("client_id"), f.idpForm.Get("client_secret")
		}
		assert.Equal(t, "client-id", id)
		assert.Equal(t, "client-secret", secret)
		assert.Equal(t, "api://app/.default", f.idpForm.Get("scope"))

		assert.Equal(t, "idp-app-jwt", f.stsForm.Get("subject_token"))
		assert.Equal(t, wifAppJWTSubjectTokenType, f.stsForm.Get("subject_token_type"))
		assert.Equal(t, testWIFAudience, f.stsForm.Get("audience"))
		assert.Equal(t, testRouteScope, f.stsForm.Get("scope"), "the federated token gets the route's scopes")
	})

	t.Run("falls back to cloud-platform when the route has no scopes", func(t *testing.T) {
		for _, impersonate := range []bool{false, true} {
			f := newFakeWIFEndpoints(t)
			cfg := f.config()
			cfg.Scopes = []string{" ", ""}
			if impersonate {
				cfg.WIFAppConfig.ServiceAccountEmail = "sa@proj.iam.gserviceaccount.com"
				cfg.WIFAppConfig.impersonationURL = f.iam.URL
			}
			provider, err := NewWIFAppAccessTokenProvider(cfg)
			require.NoError(t, err)
			_, err = provider.GetAccessToken(context.Background())
			require.NoError(t, err)

			f.mu.Lock()
			assert.Equal(t, wifAppCloudPlatformScope, f.stsForm.Get("scope"))
			if impersonate {
				assert.Equal(t, []any{wifAppCloudPlatformScope}, f.iamBody["scope"])
			}
			f.mu.Unlock()
		}
	})

	t.Run("treats a blank service account email as no impersonation", func(t *testing.T) {
		f := newFakeWIFEndpoints(t)
		cfg := f.config()
		cfg.WIFAppConfig.ServiceAccountEmail = "  "
		cfg.WIFAppConfig.impersonationURL = f.iam.URL
		provider, err := NewWIFAppAccessTokenProvider(cfg)
		require.NoError(t, err)

		token, err := provider.GetAccessToken(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "federated-token", token)
		f.mu.Lock()
		defer f.mu.Unlock()
		assert.Nil(t, f.iamBody, "IAM Credentials should not be called")
	})

	t.Run("caches tokens across calls", func(t *testing.T) {
		f := newFakeWIFEndpoints(t)
		provider, err := NewWIFAppAccessTokenProvider(f.config())
		require.NoError(t, err)
		for range 3 {
			_, err := provider.GetAccessToken(context.Background())
			require.NoError(t, err)
		}
		assert.EqualValues(t, 1, f.idpCalls.Load())
		assert.EqualValues(t, 1, f.stsCalls.Load())
	})

	t.Run("impersonates the service account with the route scopes", func(t *testing.T) {
		f := newFakeWIFEndpoints(t)
		cfg := f.config()
		cfg.WIFAppConfig.ServiceAccountEmail = "sa@proj.iam.gserviceaccount.com"
		cfg.WIFAppConfig.impersonationURL = f.iam.URL
		provider, err := NewWIFAppAccessTokenProvider(cfg)
		require.NoError(t, err)

		token, err := provider.GetAccessToken(context.Background())
		require.NoError(t, err)
		assert.Equal(t, "impersonated-token", token)

		f.mu.Lock()
		defer f.mu.Unlock()
		assert.Equal(t, wifAppCloudPlatformScope, f.stsForm.Get("scope"))
		assert.Equal(t, []any{testRouteScope}, f.iamBody["scope"])
	})

	t.Run("sends only non-blank identity provider scopes", func(t *testing.T) {
		f := newFakeWIFEndpoints(t)
		cfg := f.config()
		cfg.WIFAppConfig.IdpScopes = []string{" ", "api://app/.default", ""}
		provider, err := NewWIFAppAccessTokenProvider(cfg)
		require.NoError(t, err)
		_, err = provider.GetAccessToken(context.Background())
		require.NoError(t, err)

		f.mu.Lock()
		defer f.mu.Unlock()
		assert.Equal(t, "api://app/.default", f.idpForm.Get("scope"))
	})

	t.Run("names the identity provider when it refuses the client", func(t *testing.T) {
		f := newFakeWIFEndpoints(t)
		bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		}))
		defer bad.Close()
		cfg := f.config()
		cfg.WIFAppConfig.IdpTokenURL = bad.URL

		provider, err := NewWIFAppAccessTokenProvider(cfg)
		require.NoError(t, err)
		_, err = provider.GetAccessToken(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "identity provider")
		assert.EqualValues(t, 0, f.stsCalls.Load())
	})

	// The first call to a hanging endpoint waits until its request is cancelled,
	// and later calls go to the real fake, so the test can check that the next
	// request is not stuck behind the cancelled one.
	hangFirst := func(t *testing.T, next http.Handler) *httptest.Server {
		t.Helper()
		var calls atomic.Int32
		release := make(chan struct{})
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return
			}
			next.ServeHTTP(w, r)
		}))
		// Cleanups run last-in first-out: release the handler, then close the server.
		t.Cleanup(s.Close)
		t.Cleanup(func() { close(release) })
		return s
	}
	for _, tc := range []struct {
		name string
		hang func(f *fakeWIFEndpoints, cfg *WIFAppConfig, t *testing.T)
	}{
		{"identity provider", func(f *fakeWIFEndpoints, cfg *WIFAppConfig, t *testing.T) {
			cfg.IdpTokenURL = hangFirst(t, f.idp.Config.Handler).URL
		}},
		{"STS", func(f *fakeWIFEndpoints, cfg *WIFAppConfig, t *testing.T) {
			cfg.stsURL = hangFirst(t, f.sts.Config.Handler).URL
		}},
	} {
		t.Run("stops waiting for a hanging "+tc.name+" when the request is cancelled", func(t *testing.T) {
			f := newFakeWIFEndpoints(t)
			cfg := f.config()
			tc.hang(f, cfg.WIFAppConfig, t)
			provider, err := NewWIFAppAccessTokenProvider(cfg)
			require.NoError(t, err)

			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			start := time.Now()
			_, err = provider.GetAccessToken(ctx)
			require.ErrorIs(t, err, context.DeadlineExceeded)
			// Well under the 30 second HTTP timeout the call would otherwise wait for.
			assert.Less(t, time.Since(start), 10*time.Second)
			// A timed-out request isn't described as a configuration problem.
			_, ok := WIFAppTokenErrorMessage(&TokenRetrievalError{Err: err})
			assert.False(t, ok)

			// The cancelled request released the cache lock and cached nothing.
			token, err := provider.GetAccessToken(context.Background())
			require.NoError(t, err)
			assert.Equal(t, "federated-token", token)
		})
	}

	t.Run("does not modify the caller's HTTP client", func(t *testing.T) {
		f := newFakeWIFEndpoints(t)
		cfg := f.config()
		client := cfg.WIFAppConfig.HTTPClient
		_, err := NewWIFAppAccessTokenProvider(cfg)
		require.NoError(t, err)
		assert.Zero(t, client.Timeout)
		assert.Nil(t, client.CheckRedirect)
	})

	t.Run("sets a timeout when the caller's client has none", func(t *testing.T) {
		for _, timeout := range []time.Duration{0, -time.Second} {
			f := newFakeWIFEndpoints(t)
			cfg := f.config()
			cfg.WIFAppConfig.HTTPClient.Timeout = timeout
			provider, err := NewWIFAppAccessTokenProvider(cfg)
			require.NoError(t, err)
			source := provider.(*tokenProviderImpl).tokenSource.(*wifAppSource)
			assert.Equal(t, wifAppHTTPTimeout, source.httpClient.Timeout, "net/http treats %v as no timeout", timeout)
		}
	})

	t.Run("refuses to follow the identity provider to another origin or to http", func(t *testing.T) {
		var targetCalls atomic.Int32
		target := func(newServer func(http.Handler) *httptest.Server) *httptest.Server {
			s := newServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetCalls.Add(1)
				writeJSON(w, map[string]any{"access_token": "stolen", "token_type": "Bearer", "expires_in": 3600})
			}))
			t.Cleanup(s.Close)
			return s
		}
		for name, to := range map[string]*httptest.Server{
			"another origin": target(httptest.NewTLSServer),
			"http":           target(httptest.NewServer),
		} {
			t.Run(name, func(t *testing.T) {
				f := newFakeWIFEndpoints(t)
				cfg := f.config()
				redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// 307 resends the POST body, which can hold the client secret.
					http.Redirect(w, r, to.URL+"/token", http.StatusTemporaryRedirect)
				}))
				t.Cleanup(redirector.Close)
				cfg.WIFAppConfig.IdpTokenURL = redirector.URL + "/token"
				provider, err := NewWIFAppAccessTokenProvider(cfg)
				require.NoError(t, err)

				_, err = provider.GetAccessToken(context.Background())
				require.ErrorContains(t, err, "refusing redirect")
				assert.Zero(t, targetCalls.Load())
			})
		}
	})
}

func TestWIFAppCheckRedirect(t *testing.T) {
	redirect := func(t *testing.T, policy func(*http.Request, []*http.Request) error, from, to string, hops int) error {
		t.Helper()
		var via []*http.Request
		for range hops {
			r, err := http.NewRequest(http.MethodPost, from, nil)
			require.NoError(t, err)
			via = append(via, r)
		}
		req, err := http.NewRequest(http.MethodPost, to, nil)
		require.NoError(t, err)
		return policy(req, via)
	}

	t.Run("allows redirects within the same https origin", func(t *testing.T) {
		policy := wifAppCheckRedirect(nil)
		assert.NoError(t, redirect(t, policy, "https://idp.example/a", "https://IDP.example/b", 1))
		assert.ErrorContains(t, redirect(t, policy, "https://idp.example/a", "https://idp.example/b", 10), "stopped after 10 redirects")
	})

	t.Run("refuses other origins and http", func(t *testing.T) {
		policy := wifAppCheckRedirect(nil)
		for _, to := range []string{"https://other.example/b", "https://idp.example:8443/b", "http://idp.example/b"} {
			assert.ErrorContains(t, redirect(t, policy, "https://idp.example/a", to, 1), "refusing redirect", to)
		}
		// Without the original request, only the scheme can be checked.
		assert.NoError(t, redirect(t, policy, "", "https://other.example/b", 0))
		assert.ErrorContains(t, redirect(t, policy, "", "http://other.example/b", 0), "refusing redirect")
	})

	t.Run("keeps the caller's redirect policy", func(t *testing.T) {
		callerErr := errors.New("caller says no")
		policy := wifAppCheckRedirect(func(*http.Request, []*http.Request) error { return callerErr })
		assert.ErrorIs(t, redirect(t, policy, "https://idp.example/a", "https://idp.example/b", 1), callerErr)
	})
}

func TestWIFAppTokenErrorThroughAuthMiddleware(t *testing.T) {
	f := newFakeWIFEndpoints(t)
	cfg := f.config()
	cfg.WIFAppConfig.IdpClientSecret = "wrong"
	bad := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer bad.Close()
	cfg.WIFAppConfig.IdpTokenURL = bad.URL

	provider, err := NewWIFAppAccessTokenProvider(cfg)
	require.NoError(t, err)
	client, err := httpclient.NewProvider().New(httpclient.Options{Middlewares: []httpclient.Middleware{AuthMiddleware(provider)}})
	require.NoError(t, err)

	_, err = client.Get(f.sts.URL)
	require.Error(t, err)
	var tokenErr *TokenRetrievalError
	assert.True(t, errors.As(err, &tokenErr), "error should be a *TokenRetrievalError: %v", err)
	assert.Contains(t, err.Error(), "failed to retrieve google access token")
}

func TestNewWIFAppAccessTokenProviderValidation(t *testing.T) {
	t.Run("requires the configuration", func(t *testing.T) {
		_, err := NewWIFAppAccessTokenProvider(Config{})
		require.Error(t, err)
	})

	t.Run("names every missing setting", func(t *testing.T) {
		_, err := NewWIFAppAccessTokenProvider(Config{WIFAppConfig: &WIFAppConfig{IdpScopes: []string{" "}}})
		require.Error(t, err)
		for _, field := range []string{"workloadIdentityPoolProvider", "wifIdpTokenUrl", "wifIdpClientId", "secureJsonData.wifIdpClientSecret", "wifIdpScopes"} {
			assert.Contains(t, err.Error(), field)
		}
	})

	t.Run("requires an absolute https token URL", func(t *testing.T) {
		f := newFakeWIFEndpoints(t)
		for _, bad := range []string{"http://login.example.com/token", "login.example.com/token", "/oauth2/token", "ftp://idp/token", "https://"} {
			cfg := f.config()
			cfg.WIFAppConfig.IdpTokenURL = bad
			_, err := NewWIFAppAccessTokenProvider(cfg)
			require.Error(t, err, bad)
			assert.Contains(t, err.Error(), "wifIdpTokenUrl", bad)
		}
	})
}

func TestIsWIFApplicationIdentity(t *testing.T) {
	tests := []struct {
		authType, mode string
		want           bool
	}{
		{AuthTypeWIF, "", false},
		{AuthTypeWIF, "user", false},
		{AuthTypeWIF, WIFIdentityModeApplication, true},
		{AuthTypeWIFApp, "", true},
		// The mode only applies to Workload Identity Federation.
		{"jwt", WIFIdentityModeApplication, false},
		{"forwardOAuthIdentity", WIFIdentityModeApplication, false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, IsWIFApplicationIdentity(tt.authType, tt.mode), "%s/%s", tt.authType, tt.mode)
	}
}

func TestNormalizeWIFAudience(t *testing.T) {
	assert.Equal(t, testWIFAudience, normalizeWIFAudience(testWIFPoolProvider, ""))
	assert.Equal(t, testWIFAudience, normalizeWIFAudience(" /"+testWIFPoolProvider+" ", ""))
	assert.Equal(t, "//iam.example-universe.test/"+testWIFPoolProvider, normalizeWIFAudience(testWIFPoolProvider, "example-universe.test"))
	assert.Equal(t, testWIFAudience, normalizeWIFAudience(testWIFAudience, ""))
	assert.Equal(t, testWIFAudience, normalizeWIFAudience("https://iam.googleapis.com/"+testWIFPoolProvider, ""))
	assert.Equal(t, "", normalizeWIFAudience("", ""))
}
