package tokenprovider

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWIFAppConfigErrorMessage(t *testing.T) {
	err := WIFAppConfig{}.Validate()
	msg := WIFAppConfigErrorMessage(err)
	assert.Contains(t, msg, "Workload Identity Federation (application) is not configured correctly")
	assert.Contains(t, msg, "wifIdpTokenUrl", "the message keeps the settings named by the error")
}

func TestWIFAppTokenErrorMessage(t *testing.T) {
	t.Run("describes a token retrieval error, also when wrapped", func(t *testing.T) {
		idpErr := errors.New("fetching application token from identity provider: invalid_client")
		// What an HTTP client returns when AuthMiddleware fails.
		err := &url.Error{Op: "Get", URL: "https://monitoring.googleapis.com", Err: &TokenRetrievalError{Err: idpErr}}

		msg, ok := WIFAppTokenErrorMessage(fmt.Errorf("health check: %w", err))
		assert.True(t, ok)
		assert.Contains(t, msg, "could not get a Google access token: fetching application token from identity provider: invalid_client.")
		assert.Contains(t, msg, "Workload Identity User role")
	})

	t.Run("leaves a cancelled or timed-out request to the caller", func(t *testing.T) {
		for _, ctxErr := range []error{context.Canceled, context.DeadlineExceeded} {
			err := &url.Error{Op: "Get", URL: "https://monitoring.googleapis.com", Err: &TokenRetrievalError{Err: ctxErr}}
			msg, ok := WIFAppTokenErrorMessage(err)
			assert.False(t, ok, ctxErr.Error())
			assert.Empty(t, msg)
		}
	})

	t.Run("leaves other errors to the caller", func(t *testing.T) {
		msg, ok := WIFAppTokenErrorMessage(errors.New("dial tcp: connection refused"))
		assert.False(t, ok)
		assert.Empty(t, msg)
	})
}
