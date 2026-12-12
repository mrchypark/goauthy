package e2e

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/browser"
)

func jsonBody(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestUserTableAccountAdministration(t *testing.T) {
	if os.Getenv("GOAUTHY_E2E_USER_TABLE_ADMIN") != "1" {
		t.Skip("set GOAUTHY_E2E_USER_TABLE_ADMIN=1 to run the user-table account journey")
	}
	base := strings.TrimRight(os.Getenv("GOAUTHY_E2E_URL"), "/")
	username, password := os.Getenv("GOAUTHY_E2E_BROWSER_USERNAME"), os.Getenv("GOAUTHY_E2E_BROWSER_PASSWORD")
	if base == "" || username == "" || password == "" {
		t.Fatal("the server URL and bootstrap browser credentials are required")
	}
	client := managedBrowserClient(t)
	cookie := managedLogin(t, client, base, base, username, password)
	csrf, err := browser.DeriveCSRFToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	adminHeaders := map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin", "X-CSRF-Token": csrf}
	jsonHeaders := map[string]string{"Content-Type": "application/json"}
	do := func(method, target, body string, headers map[string]string, want int) []byte {
		t.Helper()
		r := managedDo(t, client, method, base+target, strings.NewReader(body), headers)
		raw := managedBody(t, r)
		if r.StatusCode != want {
			preview := string(raw)
			if len(preview) > 300 {
				preview = preview[:300]
			}
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, target, r.StatusCode, want, preview)
		}
		return raw
	}
	suffix := strings.ToLower(rand.Text()[:10])
	table := "staff-" + suffix
	createTable := jsonBody(t, map[string]any{
		"id": table, "name": "Staff", "identifier": "email", "registration_enabled": false,
		"auth_methods": []string{"password"}, "provider_ids": []string{},
		"fields": []map[string]any{{"name": "display_name", "type": "string", "required": true, "max_length": 64}},
	})
	do(http.MethodPost, "/auth/v1/user-tables", createTable, adminHeaders, http.StatusCreated)
	accounts := "/auth/v1/user-tables/" + table + "/users"
	createAccount := jsonBody(t, map[string]any{
		"identifier": "member@example.test", "password": "X7!cobalt-river",
		"fields": map[string]any{"display_name": "Member"},
	})
	created := do(http.MethodPost, accounts, createAccount, adminHeaders, http.StatusCreated)
	var account struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(created, &account) != nil || account.ID == "" {
		t.Fatal("account creation did not return an identifier")
	}
	login := func(secret string) string {
		t.Helper()
		body := jsonBody(t, map[string]any{"identifier": "member@example.test", "password": secret})
		raw := do(http.MethodPost, "/auth/v1/user-tables/"+table+"/login", body, jsonHeaders, http.StatusOK)
		var session struct {
			Token string `json:"access_token"`
		}
		if json.Unmarshal(raw, &session) != nil || session.Token == "" {
			t.Fatal("login did not return an access token")
		}
		return session.Token
	}
	token := login("X7!cobalt-river")
	bearer := map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + token}
	var sessions []struct {
		ID      string `json:"id"`
		Current bool   `json:"current"`
	}
	if json.Unmarshal(do(http.MethodGet, "/auth/v1/user-tables/"+table+"/sessions", "", bearer, http.StatusOK), &sessions) != nil || len(sessions) != 1 || !sessions[0].Current {
		t.Fatalf("sessions=%+v", sessions)
	}
	change := jsonBody(t, map[string]any{"current_password": "X7!cobalt-river", "new_password": "X8!copper-river", "new_password_confirmation": "X8!copper-river"})
	do(http.MethodPost, "/auth/v1/user-tables/"+table+"/password", change, bearer, http.StatusNoContent)
	oldLogin := jsonBody(t, map[string]any{"identifier": "member@example.test", "password": "X7!cobalt-river"})
	do(http.MethodPost, "/auth/v1/user-tables/"+table+"/login", oldLogin, jsonHeaders, http.StatusUnauthorized)
	rotated := login("X8!copper-river")
	do(http.MethodGet, "/auth/v1/user-tables/"+table+"/sessions", "", map[string]string{"Authorization": "Bearer " + rotated}, http.StatusOK)
	if json.Unmarshal(do(http.MethodGet, accounts+"/"+account.ID+"/sessions", "", adminHeaders, http.StatusOK), &sessions) != nil || len(sessions) != 2 {
		t.Fatalf("admin sessions=%+v", sessions)
	}
	do(http.MethodDelete, accounts+"/"+account.ID+"/sessions", "", adminHeaders, http.StatusNoContent)
	do(http.MethodGet, "/auth/v1/user-tables/"+table+"/sessions", "", map[string]string{"Authorization": "Bearer " + rotated}, http.StatusUnauthorized)
	reset := jsonBody(t, map[string]any{"password": "X9!nickel-river", "password_confirmation": "X9!nickel-river"})
	do(http.MethodPost, accounts+"/"+account.ID+"/password", reset, adminHeaders, http.StatusNoContent)
	resetToken := login("X9!nickel-river")
	do(http.MethodPut, accounts+"/"+account.ID, jsonBody(t, map[string]any{"disabled": true}), adminHeaders, http.StatusOK)
	do(http.MethodGet, "/auth/v1/user-tables/"+table+"/sessions", "", map[string]string{"Authorization": "Bearer " + resetToken}, http.StatusUnauthorized)
	do(http.MethodPut, accounts+"/"+account.ID, jsonBody(t, map[string]any{"disabled": false}), adminHeaders, http.StatusOK)
	enabledToken := login("X9!nickel-river")
	do(http.MethodDelete, accounts+"/"+account.ID, "", adminHeaders, http.StatusNoContent)
	do(http.MethodGet, "/auth/v1/user-tables/"+table+"/sessions", "", map[string]string{"Authorization": "Bearer " + enabledToken}, http.StatusUnauthorized)
	deleteHeaders := cloneHeaders(adminHeaders)
	deleteHeaders["If-Match"] = "\"1\""
	do(http.MethodDelete, "/auth/v1/user-tables/"+table, "", deleteHeaders, http.StatusNoContent)
}
