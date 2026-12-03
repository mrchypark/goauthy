package masterkeyretirement

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestOperatorRetirementAPIUsesSecretsRightsAndServerTime(t *testing.T) {
	db := testDB(t)
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := keys.Create(context.Background(), nil, apikey.Request{Name: "operator", Access: []apikey.Access{
		{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read, apikey.Create, apikey.Update, apikey.Delete}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1_900_000_000_123).UTC()
	handler := NewHandler(db, keys, []string{"node-0"})
	handler.now = func() time.Time { return now }

	prepare := operatorRequest(http.MethodPost, basePath+"/prepare", token, `{"epoch":1,"old_key_id":"key-a","replacement_key_id":"key-b"}`)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, prepare)
	if response.Code != http.StatusOK {
		t.Fatalf("prepare status=%d body=%s", response.Code, response.Body.String())
	}
	var prepared barrierJSON
	if err := json.Unmarshal(response.Body.Bytes(), &prepared); err != nil {
		t.Fatal(err)
	}
	if prepared.PreparedAt != now.UnixMilli() || len(prepared.Membership) != 1 || prepared.Membership[0] != "node-0" {
		t.Fatalf("prepared=%+v", prepared)
	}

	get := operatorRequest(http.MethodGet, basePath, token, "")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, get)
	if response.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), token) {
		t.Fatal("response leaked API-key bearer token")
	}

	for _, action := range []string{"fence", "abort"} {
		request := operatorRequest(http.MethodPost, basePath+"/"+action, token, `{"epoch":1}`)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", action, response.Code, response.Body.String())
		}
	}
}

func TestOperatorRetirementAPIRejectsAmbiguousOrUnsafeRequests(t *testing.T) {
	db := testDB(t)
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := keys.Create(context.Background(), nil, apikey.Request{Name: "operator", Access: []apikey.Access{{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read, apikey.Create, apikey.Update}}}})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(db, keys, []string{"node-0"})
	for _, request := range []*http.Request{
		operatorRequest(http.MethodPost, basePath+"/prepare", token, `{"epoch":1,"epoch":1,"old_key_id":"a","replacement_key_id":"b"}`),
		operatorRequest(http.MethodPost, basePath+"/fence", token, `{"epoch":1,"old_key_id":"a"}`),
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
	}

	request := operatorRequest(http.MethodGet, basePath, token, "")
	request.Header.Add("Authorization", "API-Key "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("repeated authorization status=%d", response.Code)
	}

	request = operatorRequest(http.MethodGet, basePath, token, "")
	request.URL.RawQuery = "unexpected=1"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("query status=%d", response.Code)
	}

	request = operatorRequest(http.MethodGet, basePath, token, "")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-site status=%d", response.Code)
	}

	request = operatorRequest(http.MethodGet, basePath+"/prepare", token, "")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET action status=%d", response.Code)
	}

	request = operatorRequest(http.MethodPost, basePath+"/prepare", token, `{"Epoch":1,"old_key_id":"a","replacement_key_id":"b"}`)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("non-canonical JSON status=%d", response.Code)
	}
	request = operatorRequest(http.MethodPost, basePath+"/prepare", token, strings.Repeat("x", bodyLimit+1))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("oversized body status=%d", response.Code)
	}
	request = operatorRequest(http.MethodGet, basePath, token, "")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Add("Sec-Fetch-Site", "same-origin")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("repeated fetch-site status=%d", response.Code)
	}
	for _, site := range []string{"same-origin, cross-site", "unknown-site"} {
		request = operatorRequest(http.MethodGet, basePath, token, "")
		request.Header.Set("Sec-Fetch-Site", site)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("unsafe fetch-site %q status=%d", site, response.Code)
		}
	}
	for _, site := range []string{"same-origin", "same-site", "none"} {
		request = operatorRequest(http.MethodGet, basePath, token, "")
		request.Header.Set("Sec-Fetch-Site", site)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Fatalf("safe fetch-site %q status=%d", site, response.Code)
		}
	}

	response = httptest.NewRecorder()
	NewHandler(db, keys, []string{"node-0", "node-1"}).ServeHTTP(response, operatorRequest(http.MethodGet, basePath, token, ""))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("invalid topology status=%d", response.Code)
	}
	response = httptest.NewRecorder()
	NewHandler(db, keys, []string{"node-0", "node-1"}).ServeHTTP(response, httptest.NewRequest(http.MethodGet, basePath, nil))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated invalid topology status=%d", response.Code)
	}
}

func TestOperatorRetirementAPIRejectsRevokedRead(t *testing.T) {
	db := testDB(t)
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := keys.Create(context.Background(), nil, apikey.Request{Name: "reader", Access: []apikey.Access{{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.PrepareMasterKeyRetirement(context.Background(), db, storage.MasterKeyRetirementPrepareRequest{
		Epoch: 1, OldKeyID: "key-a", ReplacementKeyID: "key-b", MemberIDs: []string{"node-0"}, PreparedAt: time.UnixMilli(1_900_000_000_000).UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(context.Background(), db, rhiza.ExecuteRequest{RequestID: "retirement-http-revoke-read", SQL: `DELETE FROM api_key_access WHERE key_name=? AND group_name='Secrets' AND right_name='read'`, Args: []any{"reader"}}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	NewHandler(db, keys, []string{"node-0"}).ServeHTTP(response, operatorRequest(http.MethodGet, basePath, token, ""))
	if response.Code != http.StatusForbidden {
		t.Fatalf("revoked read status=%d", response.Code)
	}
}

func operatorRequest(method, path, token, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "API-Key "+token)
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func testDB(t *testing.T) *rhiza.DB {
	t.Helper()
	db, err := rhiza.Open(context.Background(), rhiza.Config{NodeID: "retirement-http", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

func testManagedHTTPNodeID(podUID string) string {
	sum := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + podUID))
	return "rhiza-n-" + hex.EncodeToString(sum[:])
}

func TestDynamicOperatorRetirementAPILifecycleAndRotation(t *testing.T) {
	db := testDB(t)
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := keys.Create(context.Background(), nil, apikey.Request{Name: "operator", Access: []apikey.Access{
		{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read, apikey.Create, apikey.Update, apikey.Delete}},
	}})
	if err != nil {
		t.Fatal(err)
	}

	n0 := testManagedHTTPNodeID("pod-0")
	n1 := testManagedHTTPNodeID("pod-1")
	n2 := testManagedHTTPNodeID("pod-2")
	n3 := testManagedHTTPNodeID("pod-3")
	n4 := testManagedHTTPNodeID("pod-4")

	var mu sync.Mutex
	snapshot := storage.MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n0,
		MemberIDs:   []string{n3, n1, n0, n2},
		Generation:  1,
	}
	provider := storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
		mu.Lock()
		defer mu.Unlock()
		return snapshot, nil
	})
	setSnapshot := func(s storage.MembershipSnapshot) {
		mu.Lock()
		defer mu.Unlock()
		snapshot = s
	}

	now := time.UnixMilli(1_900_000_000_000).UTC()
	handler := NewDynamicHandler(db, keys, provider)
	handler.now = func() time.Time { return now }

	// Epoch 1 on 4-node cluster: prepare -> get -> fence -> abort.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/prepare", token, `{"epoch":1,"old_key_id":"key-a","replacement_key_id":"key-b"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("prepare status=%d body=%s", rec.Code, rec.Body.String())
	}
	var prepared barrierJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &prepared); err != nil {
		t.Fatal(err)
	}
	if len(prepared.Membership) != 4 {
		t.Fatalf("prepared membership=%v", prepared.Membership)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodGet, basePath, token, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/fence", token, `{"epoch":1}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("fence status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/abort", token, `{"epoch":1}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("abort status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Rotate membership dynamically to 5 new PodUIDs without restarting handler.
	members5 := []string{n4, n2, n0, n3, n1}
	setSnapshot(storage.MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n4,
		MemberIDs:   members5,
		Generation:  2,
	})
	now = now.Add(time.Minute)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/prepare", token, `{"epoch":2,"old_key_id":"key-a","replacement_key_id":"key-b"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotated prepare status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prepared); err != nil {
		t.Fatal(err)
	}
	if len(prepared.Membership) != 5 {
		t.Fatalf("rotated membership=%v", prepared.Membership)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/fence", token, `{"epoch":2}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotated fence status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, id := range members5 {
		nodeSnap := storage.MembershipSnapshot{Managed: true, LocalNodeID: id, MemberIDs: members5}
		if _, err := storage.AttestMasterKeyRetirementWithMembership(context.Background(), db, storage.MasterKeyRetirementAttestationRequest{
			Epoch: 2, NodeID: id, BootID: id + "-boot", ActiveKeyID: "key-b", AttestationSequence: 1, AttestedAt: now.Add(time.Second),
		}, nodeSnap); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(2 * time.Second)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/ready", token, `{"epoch":2}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotated ready status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDynamicOperatorRetirementAPIFailClosedBoundaries(t *testing.T) {
	db := testDB(t)
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := keys.Create(context.Background(), nil, apikey.Request{Name: "operator", Access: []apikey.Access{
		{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read, apikey.Create, apikey.Update, apikey.Delete}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, readOnlyToken, err := keys.Create(context.Background(), nil, apikey.Request{Name: "reader", Access: []apikey.Access{
		{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read}},
	}})
	if err != nil {
		t.Fatal(err)
	}

	n0 := testManagedHTTPNodeID("pod-0")
	n0b := testManagedHTTPNodeID("pod-0b")
	n1 := testManagedHTTPNodeID("pod-1")
	n2 := testManagedHTTPNodeID("pod-2")
	outsider := testManagedHTTPNodeID("pod-outsider")

	var mu sync.Mutex
	snapshot := storage.MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n0,
		MemberIDs:   []string{n0, n1, n2},
	}
	var providerErr error
	handler := NewDynamicHandler(db, keys, storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
		mu.Lock()
		defer mu.Unlock()
		if providerErr != nil {
			return storage.MembershipSnapshot{}, providerErr
		}
		return snapshot, nil
	}))
	now := time.UnixMilli(1_900_000_000_000).UTC()
	handler.now = func() time.Time { return now }

	// Prepare epoch 1 in steady state.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/prepare", token, `{"epoch":1,"old_key_id":"key-a","replacement_key_id":"key-b"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("prepare status=%d body=%s", rec.Code, rec.Body.String())
	}

	// TransitionActive=true with valid structure: POSTs return 503, GET returns 200, unauth/forbidden still checked first.
	mu.Lock()
	snapshot.TransitionActive = true
	mu.Unlock()
	for _, action := range []string{"prepare", "fence", "ready", "abort"} {
		body := `{"epoch":1}`
		if action == "prepare" {
			body = `{"epoch":2,"old_key_id":"key-a","replacement_key_id":"key-b"}`
		}
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/"+action, token, body))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("transition active %s status=%d", action, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodGet, basePath, token, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("transition active valid-member GET status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, basePath, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth during transition status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/fence", readOnlyToken, `{"epoch":1}`))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("forbidden during transition status=%d", rec.Code)
	}

	// Non-member LocalNodeID, invalid <3 voters, and provider error all fail with 503 on both GET and POST.
	for _, bad := range []storage.MembershipSnapshot{
		{Managed: true, LocalNodeID: outsider, MemberIDs: []string{n0, n1, n2}},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1}},
		{Managed: true, LocalNodeID: n0, TransitionActive: true},
	} {
		mu.Lock()
		snapshot = bad
		mu.Unlock()
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, operatorRequest(http.MethodGet, basePath, token, ""))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("bad membership %#v GET status=%d", bad, rec.Code)
		}
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/abort", token, `{"epoch":1}`))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("bad membership %#v POST status=%d", bad, rec.Code)
		}
	}

	mu.Lock()
	providerErr = errors.New("cluster admission unavailable")
	mu.Unlock()
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodGet, basePath, token, ""))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("provider error GET status=%d", rec.Code)
	}

	// Membership drift while prepared: POST /fence returns 409, POST /abort returns 200.
	mu.Lock()
	providerErr = nil
	snapshot = storage.MembershipSnapshot{Managed: true, LocalNodeID: n1, MemberIDs: []string{n0b, n1, n2}}
	mu.Unlock()
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/fence", token, `{"epoch":1}`))
	if rec.Code != http.StatusConflict {
		t.Fatalf("drifted fence status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/abort", token, `{"epoch":1}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("drifted abort status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestDynamicOperatorRetirementAPI64MembersPrepareAndFence(t *testing.T) {
	db := testDB(t)
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := keys.Create(context.Background(), nil, apikey.Request{Name: "operator", Access: []apikey.Access{
		{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read, apikey.Create, apikey.Update, apikey.Delete}},
	}})
	if err != nil {
		t.Fatal(err)
	}

	members := make([]string, 64)
	for i := range members {
		members[i] = testManagedHTTPNodeID("pod-64-" + string(rune('a'+i/26)) + string(rune('a'+i%26)))
	}
	provider := storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
		return storage.MembershipSnapshot{
			Managed:     true,
			LocalNodeID: members[0],
			MemberIDs:   members,
			Generation:  1,
		}, nil
	})
	now := time.UnixMilli(1_900_000_000_000).UTC()
	handler := NewDynamicHandler(db, keys, provider)
	handler.now = func() time.Time { return now }

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/prepare", token, `{"epoch":1,"old_key_id":"key-a","replacement_key_id":"key-b"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("64-member prepare status=%d body=%s", rec.Code, rec.Body.String())
	}
	var prepared barrierJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &prepared); err != nil {
		t.Fatal(err)
	}
	if len(prepared.Membership) != 64 || prepared.State != storage.MasterKeyRetirementPrepared {
		t.Fatalf("64-member prepared=%+v", prepared)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodGet, basePath, token, ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("64-member get status=%d body=%s", rec.Code, rec.Body.String())
	}

	now = now.Add(time.Second)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, operatorRequest(http.MethodPost, basePath+"/fence", token, `{"epoch":1}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("64-member fence status=%d body=%s", rec.Code, rec.Body.String())
	}
	var fenced barrierJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &fenced); err != nil {
		t.Fatal(err)
	}
	if fenced.State != storage.MasterKeyRetirementFenced || len(fenced.Membership) != 64 {
		t.Fatalf("64-member fenced=%+v", fenced)
	}
}
