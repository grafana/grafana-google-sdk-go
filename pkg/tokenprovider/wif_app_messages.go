package tokenprovider

import (
	"context"
	"errors"
	"fmt"
)

// User-facing messages for Workload Identity Federation with an application
// identity, for data source health checks and query errors. They don't name a
// Google product, so each plugin can use them as they are or add its own context,
// such as the IAM roles its API needs.

// WIFAppUnauthorizedHint is the advice to give when a Google API rejects the
// federated (or impersonated) access token with 401 Unauthorized.
const WIFAppUnauthorizedHint = "Verify the workload identity pool provider and, if set, the service account email."

const wifAppTokenErrorFormat = "Workload Identity Federation (application) could not get a Google access token: %v. " +
	"Check the identity provider token URL, client ID, client secret and scopes; that the workload identity pool provider " +
	"trusts the application token (issuer, allowed audiences, attribute condition); and, when a service account email is set, " +
	"that the federated principal has the Workload Identity User role on it."

// WIFAppConfigErrorMessage describes an invalid application identity
// configuration, such as an error from WIFAppConfig.Validate or
// NewWIFAppAccessTokenProvider. The error names the data source settings
// involved.
func WIFAppConfigErrorMessage(err error) string {
	return fmt.Sprintf("Workload Identity Federation (application) is not configured correctly: %v.", err)
}

// WIFAppTokenErrorMessage describes a failure to get the Google access token,
// that is, an error that wraps a *TokenRetrievalError from AuthMiddleware, with
// what to check in the identity provider and Google Cloud. It reports false for
// other errors, such as an unreachable Google API, and for a request that was
// cancelled or timed out while getting the token, which callers should report
// as they are.
//
// Use it only for data sources configured for application identity:
// AuthMiddleware returns a *TokenRetrievalError for every token provider.
func WIFAppTokenErrorMessage(err error) (string, bool) {
	var tokenErr *TokenRetrievalError
	if !errors.As(err, &tokenErr) {
		return "", false
	}
	if errors.Is(tokenErr.Err, context.Canceled) || errors.Is(tokenErr.Err, context.DeadlineExceeded) {
		return "", false
	}
	return fmt.Sprintf(wifAppTokenErrorFormat, tokenErr.Err), true
}
