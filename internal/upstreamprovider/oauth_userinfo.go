package upstreamprovider

import (
	"bytes"
	"context"
	stdjson "encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	json "github.com/go-json-experiment/json"
)

const userinfoMaxBytes = 64 << 10 // 64 KiB

// exchangeOAuthUserInfo exchanges an access token for a userinfo-subject
// via the provider's UserInfoEndpoint. It is used exclusively by the
// ProviderKindOAuthUserInfo flow and ignores any id_token in the token
// response.
func (e *OAuth2TokenExchanger) exchangeOAuthUserInfo(ctx context.Context, providerID string, cfg Config, accessToken string) (*TokenExchangeResult, error) {
	if accessToken == "" {
		return nil, errTokenExchange
	}
	preset := catalogProfile(cfg)
	method := http.MethodGet
	var requestBody io.Reader
	if preset != nil {
		switch preset.ID {
		case "linear":
			method = http.MethodPost
			requestBody = strings.NewReader(`{"query":"query Me { viewer { id email active } }"}`)
		case "monday":
			method = http.MethodPost
			requestBody = strings.NewReader(`{"query":"query { me { id email enabled }}"}`)
		case "vkid":
			method = http.MethodPost
			requestBody = strings.NewReader(url.Values{"access_token": {accessToken}}.Encode())
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, cfg.UserInfoEndpoint, requestBody)
	if err != nil {
		return nil, errTokenExchange
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	if requestBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if isVKID(cfg) {
		query := req.URL.Query()
		query.Set("client_id", cfg.ClientID)
		req.URL.RawQuery = query.Encode()
		req.Header.Del("Authorization")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if preset != nil {
		for name, value := range preset.Headers {
			req.Header.Set(name, value)
		}
		if preset.ID == "twitch" {
			req.Header.Set("Client-Id", cfg.ClientID)
		}
		if preset.ID == "trakt" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("trakt-api-key", cfg.ClientID)
			req.Header.Set("trakt-api-version", "2")
		}
	}

	resp, err := e.httpClient(cfg).Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errTokenExchange
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errTokenExchange
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, userinfoMaxBytes+1))
	if err != nil || len(body) > userinfoMaxBytes {
		return nil, errTokenExchange
	}
	if !utf8.Valid(body) {
		return nil, errTokenExchange
	}
	sub, profile, err := parseOAuthUserInfo(body, preset)
	if err != nil {
		return nil, errTokenExchange
	}
	subject := SubjectResult{ProviderID: providerID, Subject: sub}
	if err := subject.Validate(); err != nil {
		return nil, errTokenExchange
	}
	return &TokenExchangeResult{Subject: &subject, OAuthProfile: profile}, nil
}

// OAuthProfile never carries signed claims or an email-verification assertion.
// Provider-returned email can create a new unverified account, not auto-link one.
type OAuthProfile struct {
	Email string
}

func parseOAuthUserInfo(body []byte, preset *ProviderPreset) (string, *OAuthProfile, error) {
	if preset == nil {
		sub, err := parseUserInfoSub(body)
		return sub, nil, err
	}
	var root map[string]stdjson.RawMessage
	if err := strictProviderJSON(body, &root); err != nil || root == nil {
		return "", nil, errTokenExchange
	}
	if preset.ID == "vkid" && len(root["error"]) != 0 {
		return "", nil, errTokenExchange
	}
	if raw := root["error"]; len(raw) != 0 && string(raw) != "null" && string(raw) != `""` {
		return "", nil, errTokenExchange
	}
	if len(root["errors"]) != 0 {
		return "", nil, errTokenExchange
	}
	if preset.ID == "naver" && string(root["resultcode"]) != `"00"` {
		return "", nil, errTokenExchange
	}
	if preset.ID == "lark" && string(root["code"]) != "0" {
		return "", nil, errTokenExchange
	}
	if preset.ID == "mailcow" && (string(root["success"]) != "true" ||
		(string(root["active"]) != "1" && string(root["active"]) != `"1"`)) {
		return "", nil, errTokenExchange
	}
	read := func(path string) stdjson.RawMessage {
		raw := stdjson.RawMessage(body)
		for _, key := range strings.Split(path, ".") {
			if key == "0" {
				var array []stdjson.RawMessage
				if strictProviderJSON(raw, &array) != nil || len(array) != 1 {
					return nil
				}
				raw = array[0]
				continue
			}
			var object map[string]stdjson.RawMessage
			if strictProviderJSON(raw, &object) != nil {
				return nil
			}
			raw = object[key]
		}
		return raw
	}
	var subject string
	raw := read(preset.SubjectPath)
	if len(raw) == 0 {
		return "", nil, errTokenExchange
	}
	if preset.NumericSubject && isCanonicalPositiveDecimal(raw) {
		subject = string(raw)
	} else if err := strictProviderJSON(raw, &subject); err != nil {
		return "", nil, errTokenExchange
	}
	if subject == "" {
		return "", nil, errTokenExchange
	}
	if preset.ID == "linear" && !bytes.Equal(read("data.viewer.active"), []byte("true")) {
		return "", nil, errTokenExchange
	}
	if preset.ID == "monday" && !bytes.Equal(read("data.me.enabled"), []byte("true")) {
		return "", nil, errTokenExchange
	}
	if preset.NumericSubject && !isCanonicalPositiveDecimal([]byte(subject)) {
		return "", nil, errTokenExchange
	}
	var profile *OAuthProfile
	if preset.EmailPath != "" {
		if rawEmail := read(preset.EmailPath); len(rawEmail) != 0 && string(rawEmail) != "null" {
			var email string
			if strictProviderJSON(rawEmail, &email) != nil {
				return "", nil, errTokenExchange
			}
			if email != "" {
				profile = &OAuthProfile{Email: email}
			}
		}
	}
	return subject, profile, nil
}

// userinfoSub is the strict JSON target for userinfo responses.
// The json package rejects duplicate names, invalid UTF-8, trailing
// data, and unpaired UTF-16 surrogate escapes by default (RFC 7493).
type userinfoSub struct {
	Sub string `json:"sub"`
}

// parseUserInfoSub extracts a unique non-empty "sub" string from a single
// JSON object. It uses the go-json-experiment/json decoder which enforces
// RFC 7493: rejects invalid UTF-8, duplicate object names, trailing data,
// and unpaired UTF-16 surrogate escapes.
func parseUserInfoSub(body []byte) (string, error) {
	var v userinfoSub
	if err := json.Unmarshal(body, &v); err != nil {
		return "", err
	}
	if v.Sub == "" {
		return "", errors.New("missing or empty sub in userinfo")
	}
	return v.Sub, nil
}
