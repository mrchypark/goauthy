package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/managedha"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/operator"
)

func TestGuardProbeRouting(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	s := &appStorage{managed: &managedha.Runtime{Host: &managedsql.Host{}}}
	for _, tc := range []struct {
		guard  bool
		method string
		path   string
		auth   string
		want   int
	}{
		{false, http.MethodGet, "/recovery/probe", "Bearer invalid", 204},
		{false, http.MethodPost, "/recovery/drain", "Bearer invalid", 204},
		{false, http.MethodPost, "/recovery/handoff", "Bearer invalid", 204},
		{false, http.MethodPost, "/recovery/drain-abort", "Bearer invalid", 204},
		{true, http.MethodGet, "/readyz", "", 204},
		{true, http.MethodGet, "/recovery/probe", "", 403},
		{true, http.MethodGet, "/recovery/probe", "Bearer invalid", 403},
		{true, http.MethodGet, "/recovery/probe?nonce=" + strings.Repeat("a", 64), "Bearer invalid", 403},
		{true, http.MethodPost, "/recovery/drain", "", 403},
		{true, http.MethodGet, "/recovery/drain", "Bearer invalid", 403},
		{true, http.MethodPost, "/recovery/drain", "Bearer invalid", 403},
		{true, http.MethodPost, "/recovery/handoff", "", 403},
		{true, http.MethodPost, "/recovery/handoff", "Bearer invalid", 403},
		{true, http.MethodPost, "/recovery/drain-abort", "", 403},
		{true, http.MethodPost, "/recovery/drain-abort", "Bearer invalid", 403},
	} {
		s.guarded = tc.guard
		w := httptest.NewRecorder()
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		s.withRecoveryProbe(next).ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("guard=%v method=%s path=%s auth=%q status=%d want=%d", tc.guard, tc.method, tc.path, tc.auth, w.Code, tc.want)
		}
	}
}

func TestGuardRejectsUnmanagedStartup(t *testing.T) {
	_, err := openAppStorageWithEnv(t.Context(), rhiza.Config{}, false, func(k string) string {
		if k == operator.GenerationGuardEnv {
			return operator.BeforeAckVersion
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "requires managed HA") {
		t.Fatalf("unexpected startup: %v", err)
	}
}
