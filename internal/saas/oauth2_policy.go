package saas

import (
	"math"
	"strconv"
	"time"

	"golang.org/x/oauth2"
)

// OAuth2Policy is part of the provider revision. Only public authorization
// options belong here. Protocol parameters and secrets are never configurable.
type OAuth2Policy struct {
	AuthorizationParams map[string]string `json:"authorization_params,omitempty"`
	Refresh             *RefreshPolicy    `json:"refresh,omitempty"`
}

type RefreshPolicy struct {
	Enabled       bool   `json:"enabled"`
	Strategy      string `json:"strategy,omitempty"`
	RefreshBefore string `json:"refresh_before,omitempty"`
	TokenRotation string `json:"token_rotation,omitempty"`
}

func (p *OAuth2Policy) valid() bool {
	if p == nil {
		return true
	}
	for k, v := range p.AuthorizationParams {
		switch k {
		case "access_type":
			if v != "offline" && v != "online" {
				return false
			}
		case "prompt":
			if v != "consent" && v != "login" && v != "select_account" {
				return false
			}
		default:
			return false
		}
	}
	r := p.Refresh
	if r == nil {
		return true
	}
	if r.Strategy != "" && r.Strategy != "manual" && r.Strategy != "on_demand" && r.Strategy != "proactive" {
		return false
	}
	if r.TokenRotation != "" && r.TokenRotation != "rotating" && r.TokenRotation != "reusable" {
		return false
	}
	if r.TokenRotation != "" && !r.Enabled {
		return false
	}
	if r.RefreshBefore == "" {
		return true
	}
	d, err := time.ParseDuration(r.RefreshBefore)
	return r.Enabled && (r.Strategy == "on_demand" || r.Strategy == "proactive") && err == nil && d >= 0 && d <= time.Hour
}

func (p *OAuth2Policy) manualAllowed() bool {
	return p == nil || p.Refresh == nil || p.Refresh.Enabled
}

func (p *OAuth2Policy) refreshWindow() int64 {
	d := 5 * time.Minute
	if p != nil && p.Refresh != nil && p.Refresh.RefreshBefore != "" {
		if parsed, err := time.ParseDuration(p.Refresh.RefreshBefore); err == nil {
			d = parsed
		}
	}
	return d.Milliseconds()
}

func (p *OAuth2Policy) onDemand() (int64, bool) {
	if p == nil || p.Refresh == nil || !p.Refresh.Enabled || (p.Refresh.Strategy != "on_demand" && p.Refresh.Strategy != "proactive") {
		return 0, false
	}
	return p.refreshWindow(), true
}

func (p *OAuth2Policy) proactive() (int64, bool) {
	if p == nil || p.Refresh == nil || !p.Refresh.Enabled || p.Refresh.Strategy != "proactive" {
		return 0, false
	}
	return p.refreshWindow(), true
}

// reusableRefreshToken reports whether the provider explicitly opts into
// reusable (non-rotating) refresh tokens (e.g. Google access_type=offline),
// permitting safe automatic recovery from expired refresh leases and transient
// upstream failures. Defaults to false (rotating / fail-closed to uncertain).
func (p *OAuth2Policy) reusableRefreshToken() bool {
	return p != nil && p.Refresh != nil && p.Refresh.Enabled && p.Refresh.TokenRotation == "reusable"
}

// OAuth extensions can report a relative refresh token lifetime. An omitted
// lifetime never silently removes a previously known deadline.
func refreshDeadline(token *oauth2.Token, now, previous int64) (int64, error) {
	raw := token.Extra("refresh_token_expires_in")
	if raw == nil {
		return previous, nil
	}
	var seconds int64
	switch v := raw.(type) {
	case float64:
		if math.Trunc(v) != v {
			return 0, ErrOAuth2Exchange
		}
		seconds = int64(v)
	case int64:
		seconds = v
	case string:
		var err error
		seconds, err = strconv.ParseInt(v, 10, 64)
		if err != nil {
			return 0, ErrOAuth2Exchange
		}
	default:
		return 0, ErrOAuth2Exchange
	}
	if seconds < 0 || seconds > (math.MaxInt64-now)/1000 {
		return 0, ErrOAuth2Exchange
	}
	return now + seconds*1000, nil
}
