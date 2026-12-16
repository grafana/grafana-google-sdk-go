package tokenprovider

import (
	"fmt"
	"net/http"

	"github.com/grafana/grafana-plugin-sdk-go/backend/httpclient"
)

const authenticationMiddlewareName = "GoogleAuthentication"

// TokenRetrievalError is returned by the AuthMiddleware round tripper when the
// token provider can't get an access token. Use errors.As to tell it apart from
// errors returned by the Google API call itself.
type TokenRetrievalError struct {
	Err error
}

func (e *TokenRetrievalError) Error() string {
	return fmt.Sprintf("failed to retrieve google access token: %v", e.Err)
}

func (e *TokenRetrievalError) Unwrap() error {
	return e.Err
}

func AuthMiddleware(tokenProvider TokenProvider) httpclient.Middleware {
	return httpclient.NamedMiddlewareFunc(authenticationMiddlewareName, func(opts httpclient.Options, next http.RoundTripper) http.RoundTripper {
		return httpclient.RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
			token, err := tokenProvider.GetAccessToken(req.Context())
			if err != nil {
				return nil, &TokenRetrievalError{Err: err}
			}
			req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))
			return next.RoundTrip(req)
		})
	})
}
