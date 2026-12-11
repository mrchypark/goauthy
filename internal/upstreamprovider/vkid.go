package upstreamprovider

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/url"
	"strings"
)

type vkidDeviceIDKey struct{}

func isVKID(cfg Config) bool {
	preset := catalogProfile(cfg)
	return preset != nil && preset.ID == "vkid"
}

// The device ID is first issued by VK ID on callback. It is opaque token
// exchange input, never an identity or a substitute for the stored PKCE/state.
func callbackExchangeContext(ctx context.Context, state, rawQuery string, cfg Config) (context.Context, error) {
	ctx = authorizationCodeContext(ctx, state)
	if !isVKID(cfg) {
		return ctx, nil
	}
	if state == "" || len(rawQuery) > maxQueryLen {
		return nil, errTokenExchange
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil || query.Has("error") || query.Has("error_description") ||
		len(query["state"]) != 1 || query.Get("state") != state ||
		len(query["code"]) != 1 || query.Get("code") == "" || len(query["device_id"]) != 1 ||
		!validVKIDDeviceID(query.Get("device_id")) {
		return nil, errTokenExchange
	}
	return context.WithValue(ctx, vkidDeviceIDKey{}, query.Get("device_id")), nil
}

// CallbackExchangeContext prepares provider-specific values required by the
// token exchanger while validating the callback query.
func CallbackExchangeContext(ctx context.Context, state, rawQuery string, cfg Config) (context.Context, error) {
	return callbackExchangeContext(ctx, state, rawQuery, cfg)
}

func validVKIDDeviceID(value string) bool {
	if len(value) == 0 || len(value) > 1024 {
		return false
	}
	for _, b := range []byte(value) {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func vkidSubject(raw json.RawMessage) (string, error) {
	if isCanonicalPositiveDecimal(raw) {
		return string(raw), nil
	}
	var value string
	if strictProviderJSON(raw, &value) != nil || !isCanonicalPositiveDecimal([]byte(value)) {
		return "", errTokenExchange
	}
	return value, nil
}

func (e *OAuth2TokenExchanger) exchangeVKIDToken(ctx context.Context, providerID string, cfg Config, data []byte) (*TokenExchangeResult, error) {
	var token struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		State       string          `json:"state"`
		UserID      json.RawMessage `json:"user_id"`
		Error       json.RawMessage `json:"error"`
	}
	state, _ := ctx.Value(authorizationStateKey{}).(string)
	if strictProviderJSON(data, &token) != nil || len(token.Error) != 0 || token.AccessToken == "" ||
		!strings.EqualFold(token.TokenType, "Bearer") || state == "" ||
		subtle.ConstantTimeCompare([]byte(state), []byte(token.State)) != 1 {
		return nil, errTokenExchange
	}
	userID, err := vkidSubject(token.UserID)
	if err != nil {
		return nil, errTokenExchange
	}
	result, err := e.exchangeOAuthUserInfo(ctx, providerID, cfg, token.AccessToken)
	if err != nil || result.Subject == nil || result.Subject.Subject != userID {
		return nil, errTokenExchange
	}
	return result, nil
}
