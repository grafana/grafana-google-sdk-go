package tokenprovider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"golang.org/x/oauth2/google/externalaccount"
)

// Data source settings for Workload Identity Federation (WIF) with an application
// identity. They are shared by the Google data sources that support it, so a data
// source configured by one plugin's editor means the same thing to every plugin.
const (
	// AuthTypeWIF is the jsonData.authenticationType value for Workload Identity Federation.
	AuthTypeWIF = "workloadIdentityFederation"
	// AuthTypeWIFApp is accepted as an alias for AuthTypeWIF with
	// jsonData.wifIdentityMode set to WIFIdentityModeApplication.
	AuthTypeWIFApp = "workloadIdentityFederationApp"
	// WIFIdentityModeApplication is the jsonData.wifIdentityMode value that selects
	// an application identity. An empty value or "user" selects the signed-in user,
	// whose token is exchanged outside the plugin.
	WIFIdentityModeApplication = "application"
	// WIFAppClientSecretKey is the secureJsonData key holding the identity provider
	// client secret.
	WIFAppClientSecretKey = "wifIdpClientSecret"
)

// IsWIFApplicationIdentity reports whether a data source's authenticationType and
// wifIdentityMode select Workload Identity Federation with an application identity.
func IsWIFApplicationIdentity(authenticationType, wifIdentityMode string) bool {
	return authenticationType == AuthTypeWIFApp ||
		(authenticationType == AuthTypeWIF && wifIdentityMode == WIFIdentityModeApplication)
}

const (
	// wifAppHTTPTimeout bounds each call to the identity provider, STS and IAM
	// Credentials when the caller's HTTP client has no timeout of its own.
	wifAppHTTPTimeout = 30 * time.Second

	wifAppCloudPlatformScope  = "https://www.googleapis.com/auth/cloud-platform"
	wifAppJWTSubjectTokenType = "urn:ietf:params:oauth:token-type:jwt"
	wifAppSTSTokenURL         = "https://sts.%s/v1/token"
	wifAppImpersonationURL    = "https://iamcredentials.%s/v1/projects/-/serviceAccounts/%s:generateAccessToken"
	wifAppDefaultUniverse     = "googleapis.com"
)

// WIFAppConfig is the configuration for Workload Identity Federation with an
// application identity: an identity provider application, such as a Microsoft
// Entra ID service principal or an Okta service app, rather than the signed-in
// user. The provider gets the application's token with the OAuth2 client
// credentials grant and exchanges it at Google STS, so it needs no user session
// and works for alerting, scheduled reports and public dashboards.
type WIFAppConfig struct {
	// PoolProvider is the workload identity pool provider, as
	// "projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>".
	// The "//iam.googleapis.com/projects/..." and "https://iam.googleapis.com/projects/..."
	// forms are accepted too. Data source setting: jsonData.workloadIdentityPoolProvider.
	PoolProvider string
	// ServiceAccountEmail is optional. When set, the federated token impersonates this
	// service account, and Config.Scopes apply to the impersonated token.
	// Data source setting: jsonData.wifServiceAccountEmail.
	ServiceAccountEmail string
	// IdpTokenURL is the identity provider's OAuth2 token endpoint. It must use https,
	// because the client secret is sent to it. Data source setting: jsonData.wifIdpTokenUrl.
	IdpTokenURL string
	// IdpClientID is the application's client ID. Data source setting: jsonData.wifIdpClientId.
	IdpClientID string
	// IdpClientSecret is the application's client secret.
	// Data source setting: secureJsonData.wifIdpClientSecret.
	IdpClientSecret string
	// IdpScopes are requested from the identity provider, for example
	// "api://<client-id>/.default" for Entra ID. Data source setting: jsonData.wifIdpScopes.
	IdpScopes []string
	// UniverseDomain is the Google Cloud universe domain. Empty means googleapis.com.
	UniverseDomain string
	// HTTPClient is used for the identity provider, STS and IAM Credentials calls.
	// Pass a client built from the data source's HTTP client options so that its
	// proxy settings apply. Optional; when it has no timeout, a 30 second timeout is used.
	// Redirects that leave https or the original origin are refused.
	HTTPClient *http.Client

	// Endpoint overrides for tests.
	stsURL           string
	impersonationURL string
}

// Validate reports missing or invalid settings. The error names the data source
// settings involved.
func (c WIFAppConfig) Validate() error {
	var missing []string
	if strings.TrimSpace(c.PoolProvider) == "" {
		missing = append(missing, "workloadIdentityPoolProvider")
	}
	if strings.TrimSpace(c.IdpTokenURL) == "" {
		missing = append(missing, "wifIdpTokenUrl")
	}
	if strings.TrimSpace(c.IdpClientID) == "" {
		missing = append(missing, "wifIdpClientId")
	}
	if c.IdpClientSecret == "" {
		missing = append(missing, "secureJsonData."+WIFAppClientSecretKey)
	}
	// Entra ID and Okta both reject client credentials requests without a scope.
	if len(nonBlank(c.IdpScopes)) == 0 {
		missing = append(missing, "wifIdpScopes")
	}
	if len(missing) > 0 {
		return fmt.Errorf("workload identity federation (application) requires %s to be configured", strings.Join(missing, ", "))
	}
	if u, err := url.Parse(strings.TrimSpace(c.IdpTokenURL)); err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("invalid wifIdpTokenUrl %q: must be an absolute https URL", c.IdpTokenURL)
	}
	return nil
}

// NewWIFAppAccessTokenProvider returns a token provider for Workload Identity
// Federation with an application identity, configured by cfg.WIFAppConfig. It
// returns an error when the configuration is missing or invalid.
//
// The Google access token is cached and refreshed shortly before it expires, so
// each data source instance should reuse one provider per route. A refresh runs
// the whole chain (identity provider, STS and, if set, IAM Credentials) with the
// context of the request that needs the token.
func NewWIFAppAccessTokenProvider(cfg Config) (TokenProvider, error) {
	if cfg.WIFAppConfig == nil {
		return nil, errors.New("workload identity federation (application) configuration is missing")
	}
	wif := *cfg.WIFAppConfig
	if err := wif.Validate(); err != nil {
		return nil, err
	}

	httpClient := &http.Client{Timeout: wifAppHTTPTimeout}
	if wif.HTTPClient != nil {
		c := *wif.HTTPClient
		if c.Timeout <= 0 {
			c.Timeout = wifAppHTTPTimeout
		}
		httpClient = &c
	}
	// The token requests carry the client secret, the application token or the
	// federated token, and net/http resends the body of a 307 or 308 redirect to
	// its target. httpClient is a copy, so the caller's client is not modified.
	httpClient.CheckRedirect = wifAppCheckRedirect(httpClient.CheckRedirect)

	universe := wif.UniverseDomain
	if universe == "" {
		universe = wifAppDefaultUniverse
	}

	idp := &clientcredentials.Config{
		ClientID:     strings.TrimSpace(wif.IdpClientID),
		ClientSecret: wif.IdpClientSecret,
		TokenURL:     strings.TrimSpace(wif.IdpTokenURL),
		Scopes:       nonBlank(wif.IdpScopes),
		// AuthStyleAutoDetect (the zero value) tries HTTP Basic first, falls back to
		// credentials in the body, and remembers what worked. Identity providers
		// enforce the token endpoint auth method configured on the application, so
		// hard-coding one style would break some setups.
	}

	eaCfg := externalaccount.Config{
		Audience:             normalizeWIFAudience(wif.PoolProvider, universe),
		SubjectTokenType:     wifAppJWTSubjectTokenType,
		TokenURL:             fmt.Sprintf(wifAppSTSTokenURL, universe),
		SubjectTokenSupplier: &idpSubjectTokenSupplier{idp: idp},
		UniverseDomain:       universe,
		// The route's scopes for the federated token. STS requires a scope, so
		// cloud-platform is the fallback when the route has none.
		Scopes: nonBlank(cfg.Scopes),
	}
	if len(eaCfg.Scopes) == 0 {
		eaCfg.Scopes = []string{wifAppCloudPlatformScope}
	}
	if wif.stsURL != "" {
		eaCfg.TokenURL = wif.stsURL
	}
	if strings.TrimSpace(wif.ServiceAccountEmail) != "" {
		// With impersonation, externalaccount keeps cloud-platform for the STS
		// exchange and requests Scopes for the impersonated token.
		eaCfg.Scopes = nonBlank(cfg.Scopes)
		if len(eaCfg.Scopes) == 0 {
			eaCfg.Scopes = []string{wifAppCloudPlatformScope}
		}
		eaCfg.ServiceAccountImpersonationURL = fmt.Sprintf(wifAppImpersonationURL, universe, strings.TrimSpace(wif.ServiceAccountEmail))
		if wif.impersonationURL != "" {
			eaCfg.ServiceAccountImpersonationURL = wif.impersonationURL
		}
	}

	return &tokenProviderImpl{
		tokenSource: &wifAppSource{
			cacheKey:   createCacheKey("wifapp", &cfg),
			httpClient: httpClient,
			config:     eaCfg,
		},
		cache: map[string]oauth2.Token{},
	}, nil
}

type wifAppSource struct {
	cacheKey   string
	httpClient *http.Client
	config     externalaccount.Config
}

func (s *wifAppSource) getCacheKey() string {
	return s.cacheKey
}

// getToken runs the token chain with the request's context, so a cancelled or
// timed-out request stops waiting for the identity provider, STS and IAM
// Credentials, and releases the provider's cache lock for the requests queued
// behind it. In that case it returns the context's error, so callers can tell a
// cancelled request apart from a token failure.
func (s *wifAppSource) getToken(ctx context.Context) (*oauth2.Token, error) {
	source, err := s.newTokenSource(ctx)
	if err != nil {
		return nil, err
	}
	token, err := source.Token()
	if err != nil && ctx.Err() != nil {
		// oauth2 formats the STS and IAM Credentials errors with %v, so the
		// context's error can't be found in err with errors.Is.
		return nil, ctx.Err()
	}
	return token, err
}

// newTokenSource builds the token chain for ctx. oauth2 and externalaccount take
// their HTTP client from the context. tokenProviderImpl caches the resulting
// token, so the chain itself is not kept between requests.
func (s *wifAppSource) newTokenSource(ctx context.Context) (oauth2.TokenSource, error) {
	return externalaccount.NewTokenSource(context.WithValue(ctx, oauth2.HTTPClient, s.httpClient), s.config)
}

// idpSubjectTokenSupplier gets the subject token for the STS exchange from the
// identity provider with the client credentials grant.
type idpSubjectTokenSupplier struct {
	// idp is shared by every request, so the client authentication style that
	// auto-detection settles on is remembered.
	idp *clientcredentials.Config
}

// SubjectToken implements externalaccount.SubjectTokenSupplier. ctx is the
// context the token chain was built with.
func (s *idpSubjectTokenSupplier) SubjectToken(ctx context.Context, _ externalaccount.SupplierOptions) (string, error) {
	tok, err := s.idp.Token(ctx)
	if err != nil {
		return "", fmt.Errorf("fetching application token from identity provider: %w", err)
	}
	// Entra ID and Okta return the JWT as access_token, which is what STS expects.
	return tok.AccessToken, nil
}

// normalizeWIFAudience turns a pool provider resource name into the audience STS
// expects, "//iam.<universe>/projects/<number>/locations/...". It also accepts the
// "https://iam.<universe>/projects/..." form, which is what Google Cloud shows as
// the provider's default audience and is therefore easy to paste by mistake.
func normalizeWIFAudience(provider, universe string) string {
	provider = strings.TrimSpace(provider)
	if provider == "" || strings.HasPrefix(provider, "//") {
		return provider
	}
	if rest, ok := strings.CutPrefix(provider, "https://"); ok {
		return "//" + rest
	}
	if universe == "" {
		universe = wifAppDefaultUniverse
	}
	return "//iam." + universe + "/" + strings.TrimPrefix(provider, "/")
}

// wifAppCheckRedirect returns a redirect policy that refuses redirects leaving
// https or the original origin, and otherwise applies callerPolicy, or the
// net/http default when it is nil.
func wifAppCheckRedirect(callerPolicy func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("refusing redirect to %s://%s: workload identity federation token requests are only redirected over https",
				req.URL.Scheme, req.URL.Host)
		}
		// net/http always passes the original request in via; the check keeps a
		// direct call with none from panicking.
		if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			return fmt.Errorf("refusing redirect from https://%s to https://%s: workload identity federation token requests are only redirected within the same origin",
				via[0].URL.Host, req.URL.Host)
		}
		if callerPolicy != nil {
			return callerPolicy(req, via)
		}
		// net/http's default policy.
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
}

func nonBlank(values []string) []string {
	var out []string
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}
