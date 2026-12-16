# Change Log

All notable changes to this project will be documented in this file.

## v0.5.0

- Add Workload Identity Federation with an application identity. `NewWIFAppAccessTokenProvider` gets an identity provider application's token with the OAuth2 client credentials grant, exchanges it at Google STS and optionally impersonates a service account, so data sources can use WIF without a signed-in user (alerting, scheduled reports, public dashboards). Configure it with `WIFAppConfig` (checked by `Validate`) in the new `Config.WIFAppConfig` field.
- Add the shared data source setting constants `AuthTypeWIF`, `AuthTypeWIFApp`, `WIFIdentityModeApplication` and `WIFAppClientSecretKey`, and `IsWIFApplicationIdentity`.
- Add user-facing messages for application identity: `WIFAppConfigErrorMessage`, `WIFAppTokenErrorMessage` and `WIFAppUnauthorizedHint`.
- `AuthMiddleware` now returns a `*TokenRetrievalError` when it can't get an access token, so callers can tell token errors apart from Google API errors with `errors.As`. The message is unchanged, and it still wraps the provider's error.

## v0.4.3

- Add support for reading private keys directly from JSON service account files in `readPrivateKeyFromFile`.
- Update dependencies

## v0.4.2

- Narrow token cache scope to the provider level (#17)

## v0.4.1

- Add `"https://www.googleapis.com/auth/cloud-platform"` scope to impersonated providers

## v0.4.0

- Add support for service account impersonation

## v0.3.0

- Update go version to 1.24
- Update dependencies

## v0.2.1

- Build with latest Go version 1.20.4

## v0.2.0

- Update go version to 1.20
