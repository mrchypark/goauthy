package upstreamprovider

import (
	"bytes"
	"encoding/json"
	"github.com/mrchypark/goauthy/internal/apikey"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestProviderDisplayOrder(t *testing.T) {
	f := newMutationHTTPFixture(t)
	ids := []string{"AAAAAAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBBBBBBBBBBB", "CCCCCCCCCCCCCCCCCCCCCCCC"}
	for _, id := range ids {
		f.seedProvider(id)
	}
	h, err := NewRegistryHandler(f.store, f.keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	call := func(body string, token string) int {
		r := httptest.NewRequest(http.MethodPut, "/auth/v1/providers/order", bytes.NewBufferString(body))
		if token != "" {
			r.Header.Set("Authorization", "API-Key "+token)
		}
		w := httptest.NewRecorder()
		h.OrderProviders(w, r)
		return w.Code
	}
	check := func(want []string) {
		t.Helper()
		rows, err := f.store.List(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range rows {
			got = append(got, p.ID)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("order=%v want=%v", got, want)
		}
	}
	check(ids)
	before, err := f.store.Get(f.ctx, ids[0])
	if err != nil {
		t.Fatal(err)
	}
	_, readOnly, err := f.keys.Create(f.ctx, nil, apikey.Request{Name: "order-reader", Access: []apikey.Access{{Group: authProvidersGroup, AccessRights: []apikey.Right{apikey.Read}}}})
	if err != nil {
		t.Fatal(err)
	}
	deniedBody, _ := json.Marshal(map[string]any{"ids": ids})
	if got := call(string(deniedBody), readOnly); got != 403 {
		t.Fatalf("read-only=%d", got)
	}
	ordered := []string{ids[2], ids[0], ids[1]}
	body, _ := json.Marshal(map[string]any{"ids": ordered})
	if got := call(string(body), ""); got != 401 {
		t.Fatalf("unauthenticated=%d", got)
	}
	check(ids)
	if got := call(string(body), f.token); got != 204 {
		t.Fatalf("save=%d", got)
	}
	check(ordered)
	after, err := f.store.Get(f.ctx, ids[0])
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("reorder changed provider configuration: %v", err)
	}
	for _, invalid := range []string{`{"ids":[]}`, `{"ids":["bad/id"]}`, `{"ids":["-bad"]}`, `{"ids":["AAAAAAAAAAAAAAAAAAAAAAAA","AAAAAAAAAAAAAAAAAAAAAAAA"]}`, `{"ids":null}`, `{"ids":[],"extra":true}`, `{"ids":[],"ids":[]}`} {
		if got := call(invalid, f.token); got != 400 {
			t.Fatalf("invalid body=%s status=%d", invalid, got)
		}
	}
	for _, stale := range [][]string{{ids[0]}, {ids[0], ids[1], "DDDDDDDDDDDDDDDDDDDDDDDD"}} {
		body, _ := json.Marshal(map[string]any{"ids": stale})
		if got := call(string(body), f.token); got != 409 {
			t.Fatalf("stale=%d", got)
		}
		check(ordered)
	}
	// A newly configured provider appears after the saved order.
	newID := "DDDDDDDDDDDDDDDDDDDDDDDD"
	f.seedProvider(newID)
	check(append(ordered, newID))
	if err := f.store.DeleteAuthorized(f.ctx, ids[0], "order-test-delete", f.keys, f.principal); err != nil {
		t.Fatal(err)
	}
	check([]string{ids[2], ids[1], newID})
}
