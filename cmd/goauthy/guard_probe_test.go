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
		guard bool
		path  string
		want  int
	}{
		{false, "/recovery/probe", 204},
		{true, "/readyz", 204},
		{true, "/recovery/probe", 403},
		{true, "/recovery/probe?nonce=" + strings.Repeat("a", 64), 403},
	} {
		s.guarded = tc.guard
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r.Header.Set("Authorization", "Bearer invalid")
		s.withRecoveryProbe(next).ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("guard=%v path=%s status=%d", tc.guard, tc.path, w.Code)
		}
	}
}

func TestGuardRejectsUnmanagedStartup(t *testing.T) {
	_, err := openAppStorageWithEnv(t.Context(), rhiza.Config{}, false, func(k string) string {
		if k == operator.GenerationGuardEnv {
			return operator.GuardOnlyVersion
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "requires managed HA") {
		t.Fatalf("unexpected startup: %v", err)
	}
}
