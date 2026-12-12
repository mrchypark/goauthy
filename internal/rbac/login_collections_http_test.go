package rbac

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/logincollection"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestLoginCollectionsHTTPAdminCRUD(t *testing.T) {
	t.Parallel()
	h, store, cookie, csrf := membershipHTTPFixture(t)
	if err := h.BindLoginCollections(logincollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	create := `{"id":"members","name":"Members","identifier":"email","registration_enabled":true,"auth_methods":["password"],"provider_ids":["google"],"fields":[{"name":"display_name","label":"Display name","type":"string","required":true,"max_length":64}],"enabled":true}`
	request := authCollectionRequest(http.MethodPost, "/auth/v1/user-tables", create, cookie, csrf)
	response := httptest.NewRecorder()
	h.LoginCollections(response, request)
	if response.Code != http.StatusCreated || response.Header().Get("ETag") != `"1"` {
		t.Fatalf("create status=%d etag=%q body=%s", response.Code, response.Header().Get("ETag"), response.Body.String())
	}
	if strings.Contains(response.Body.String(), `"enabled"`) {
		t.Fatalf("user table response exposes activation state: %s", response.Body.String())
	}
	var created logincollection.Definition
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID != "members" || !created.RegistrationEnabled || len(created.Fields) != 1 {
		t.Fatalf("created=%+v", created)
	}
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "disable-login-table-for-recovery", SQL: `UPDATE login_collection_definitions SET enabled=0 WHERE id='members'`}); err != nil {
		t.Fatal(err)
	}
	request = authCollectionRequest(http.MethodGet, "/auth/v1/user-tables", "", cookie, "")
	response = httptest.NewRecorder()
	h.LoginCollections(response, request)
	if response.Code != http.StatusOK || response.Body.String() == "[]\n" {
		t.Fatalf("list status=%d body=%s", response.Code, response.Body.String())
	}
	update := `{"name":"Members","identifier":"email","registration_enabled":false,"auth_methods":["password"],"provider_ids":["google"],"fields":[{"name":"display_name","label":"Display name","type":"string","required":true,"max_length":64}],"enabled":true}`
	disabledUpdate := strings.Replace(update, `"enabled":true`, `"enabled":false`, 1)
	request = authCollectionRequestWithPath(http.MethodPut, "/auth/v1/user-tables/members", disabledUpdate, cookie, csrf, map[string]string{"collection_id": "members"})
	request.Header.Set("If-Match", `"1"`)
	response = httptest.NewRecorder()
	h.LoginCollection(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("enabled=false status=%d body=%s", response.Code, response.Body.String())
	}
	request = authCollectionRequestWithPath(http.MethodPut, "/auth/v1/user-tables/members", update, cookie, csrf, map[string]string{"collection_id": "members"})
	request.Header.Set("If-Match", `"1"`)
	response = httptest.NewRecorder()
	h.LoginCollection(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") != `"2"` {
		t.Fatalf("update status=%d etag=%q body=%s", response.Code, response.Header().Get("ETag"), response.Body.String())
	}
	request = authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/user-tables/members", "", cookie, csrf, map[string]string{"collection_id": "members"})
	request.Header.Set("If-Match", `"2"`)
	response = httptest.NewRecorder()
	h.LoginCollection(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("delete status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestLoginCollectionUsersHTTP(t *testing.T) {
	t.Parallel()
	h, store, cookie, csrf := membershipHTTPFixture(t)
	loginStore := logincollection.NewStore(store.db)
	if err := h.BindLoginCollections(loginStore); err != nil {
		t.Fatal(err)
	}
	create := `{"id":"members","name":"Members","identifier":"email","registration_enabled":true,"auth_methods":["password"],"provider_ids":[],"fields":[]}`
	request := authCollectionRequest(http.MethodPost, "/auth/v1/user-tables", create, cookie, csrf)
	response := httptest.NewRecorder()
	h.LoginCollections(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := loginStore.Register(request.Context(), "members", logincollection.RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river"}); err != nil {
		t.Fatal(err)
	}
	request = authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/members/users", "", cookie, "", map[string]string{"collection_id": "members"})
	response = httptest.NewRecorder()
	h.LoginCollectionUsers(response, request)
	if response.Code != http.StatusOK || response.Body.String() == "[]\n" || !json.Valid(response.Body.Bytes()) {
		t.Fatalf("users status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestLoginCollectionAccountAdministrationHTTP(t *testing.T) {
	t.Parallel()
	h, store, cookie, csrf := membershipHTTPFixture(t)
	loginStore := logincollection.NewStore(store.db)
	if err := h.BindLoginCollections(loginStore); err != nil {
		t.Fatal(err)
	}
	create := "{\"id\":\"members\",\"name\":\"Members\",\"identifier\":\"email\",\"registration_enabled\":false,\"auth_methods\":[\"password\"],\"provider_ids\":[],\"fields\":[{\"name\":\"display_name\",\"type\":\"string\",\"required\":true,\"max_length\":64}]}"
	request := authCollectionRequest(http.MethodPost, "/auth/v1/user-tables", create, cookie, csrf)
	response := httptest.NewRecorder()
	h.LoginCollections(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create table status=%d body=%s", response.Code, response.Body.String())
	}
	paths := map[string]string{"collection_id": "members"}
	body := "{\"identifier\":\"Admin@Example.Test\",\"password\":\"X7!cobalt-river\",\"fields\":{\"display_name\":\"Admin\"}}"
	request = authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/members/users", body, cookie, csrf, paths)
	response = httptest.NewRecorder()
	h.LoginCollectionUserCreate(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create account status=%d body=%s", response.Code, response.Body.String())
	}
	var created logincollection.User
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || created.ID == "" || created.Identifier != "admin@example.test" {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	paths["user_id"] = created.ID
	request = authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/members/users/"+created.ID, "", cookie, "", paths)
	response = httptest.NewRecorder()
	h.LoginCollectionUser(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "\"email_verified\":false") {
		t.Fatalf("read account status=%d body=%s", response.Code, response.Body.String())
	}
	update := "{\"disabled\":true,\"email_verified\":true}"
	request = authCollectionRequestWithPath(http.MethodPut, "/auth/v1/user-tables/members/users/"+created.ID, update, cookie, csrf, paths)
	response = httptest.NewRecorder()
	h.LoginCollectionUser(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "\"disabled\":true") {
		t.Fatalf("update account status=%d body=%s", response.Code, response.Body.String())
	}
	enable := "{\"disabled\":false}"
	request = authCollectionRequestWithPath(http.MethodPut, "/auth/v1/user-tables/members/users/"+created.ID, enable, cookie, csrf, paths)
	response = httptest.NewRecorder()
	h.LoginCollectionUser(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("enable account status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := loginStore.Authenticate(request.Context(), "members", "admin@example.test", "X7!cobalt-river"); err != nil {
		t.Fatal(err)
	}
	request = authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/members/users/"+created.ID+"/sessions", "", cookie, "", paths)
	response = httptest.NewRecorder()
	h.LoginCollectionUserSessions(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "\"access_token\"") {
		t.Fatalf("sessions status=%d body=%s", response.Code, response.Body.String())
	}
	var sessions []logincollection.SessionInfo
	if err := json.Unmarshal(response.Body.Bytes(), &sessions); err != nil || len(sessions) != 1 {
		t.Fatalf("sessions=%+v err=%v", sessions, err)
	}
	paths["session_id"] = sessions[0].ID
	request = authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/user-tables/members/users/"+created.ID+"/sessions/"+sessions[0].ID, "", cookie, csrf, paths)
	response = httptest.NewRecorder()
	h.LoginCollectionUserSession(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("revoke session status=%d body=%s", response.Code, response.Body.String())
	}
	password := "{\"password\":\"X8!copper-river\",\"password_confirmation\":\"X8!copper-river\"}"
	request = authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/members/users/"+created.ID+"/password", password, cookie, csrf, paths)
	response = httptest.NewRecorder()
	h.LoginCollectionUserPassword(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("reset password status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := loginStore.Authenticate(request.Context(), "members", "admin@example.test", "X8!copper-river"); err != nil {
		t.Fatal(err)
	}
	request = authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/user-tables/members/users/"+created.ID, "", cookie, csrf, paths)
	response = httptest.NewRecorder()
	h.LoginCollectionUser(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("delete account status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := loginStore.Authenticate(request.Context(), "members", "admin@example.test", "X8!copper-river"); err == nil {
		t.Fatal("deleted account still authenticates")
	}
}

func TestLoginCollectionProviderOptionsHTTP(t *testing.T) {
	t.Parallel()
	h, store, cookie, _ := membershipHTTPFixture(t)
	if err := h.BindLoginCollections(logincollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	h.SetLoginCollectionProviderCatalog(func(context.Context) ([]logincollection.ProviderInfo, error) {
		return []logincollection.ProviderInfo{{ID: "google", Name: "Google", LogoURL: "/google.svg"}}, nil
	})
	request := authCollectionRequest(http.MethodGet, "/auth/v1/user-table-providers", "", cookie, "")
	response := httptest.NewRecorder()
	h.LoginCollectionProviders(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"id":"google"`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}
