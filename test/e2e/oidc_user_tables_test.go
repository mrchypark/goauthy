package e2e

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/browser"
)

func TestOIDCUserTableBinding(t *testing.T) {
	if os.Getenv("GOAUTHY_E2E_OIDC_USER_TABLES") != "1" {
		t.Skip("set GOAUTHY_E2E_OIDC_USER_TABLES=1 to run the user-table OIDC journey")
	}
	base := strings.TrimRight(os.Getenv("GOAUTHY_E2E_URL"), "/")
	username, password := os.Getenv("GOAUTHY_E2E_BROWSER_USERNAME"), os.Getenv("GOAUTHY_E2E_BROWSER_PASSWORD")
	if base == "" || username == "" || password == "" {
		t.Fatal("the server URL and bootstrap browser credentials are required")
	}
	browserClient := managedBrowserClient(t)
	cookie := managedLogin(t, browserClient, base, base, username, password)
	csrf, err := browser.DeriveCSRFToken(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	adminHeaders := map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin", "X-CSRF-Token": csrf}
	jsonHeaders := map[string]string{"Content-Type": "application/json"}
	formHeaders := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin", "Origin": base}
	request := func(method, target, body string, headers map[string]string, want int) (*http.Response, []byte) {
		t.Helper()
		if strings.HasPrefix(target, "/") {
			target = base + target
		}
		r := managedDo(t, browserClient, method, target, strings.NewReader(body), headers)
		raw := managedBody(t, r)
		if r.StatusCode != want {
			preview := string(raw)
			if len(preview) > 400 {
				preview = preview[:400]
			}
			t.Fatalf("%s %s: status=%d want=%d body=%s", method, r.Request.URL.Path, r.StatusCode, want, preview)
		}
		return r, raw
	}
	const tables = "/auth/v1/user-tables/"
	_, raw := request("GET", tables+"_admin", "", adminHeaders, http.StatusOK)
	var defaultTable struct {
		ID      string `json:"id"`
		Enabled bool   `json:"oidc_enabled"`
	}
	if json.Unmarshal(raw, &defaultTable) != nil || defaultTable.ID != "_admin" || !defaultTable.Enabled {
		t.Fatal("reserved admin table missing or unavailable")
	}

	suffix := strings.ToLower(rand.Text()[:10])
	first, second, clientID := "first-"+suffix, "second-"+suffix, "rp-"+suffix
	const login = "member"
	const firstPassword, secondPassword = "First-Table-Password-0", "Second-Table-Password-0"
	createTable := func(id, pass string) string {
		t.Helper()
		table := fmt.Sprintf(`{"id":%q,"name":%q,"identifier":"username","registration_enabled":true,"oidc_enabled":true,"auth_methods":["password"],"provider_ids":[],"fields":[{"name":"plan","type":"string"}]}`, id, id)
		request("POST", strings.TrimSuffix(tables, "/"), table, adminHeaders, http.StatusCreated)
		registration := fmt.Sprintf(`{"identifier":%q,"password":%q,"password_confirmation":%q,"fields":{"plan":"internal"}}`, login, pass, pass)
		_, raw := request("POST", tables+id+"/register", registration, jsonHeaders, http.StatusCreated)
		var account struct{ ID string }
		if json.Unmarshal(raw, &account) != nil || account.ID == "" {
			t.Fatal("registration did not return an account ID")
		}
		return "ut:" + id + ":" + account.ID
	}
	firstSubject, secondSubject := createTable(first, firstPassword), createTable(second, secondPassword)

	const redirectURI = "https://rp.example.test/callback"
	const clientsURL = "/auth/v1/clients"
	clientConfiguration := func(table string) string {
		return fmt.Sprintf(`"confidential":false,"redirect_uris":[%q],"enabled_flows":["authorization_code","refresh_token"],"scopes":["openid","profile","offline_access"],"default_scopes":["openid"],"user_table_id":%q`, redirectURI, table)
	}
	created, _ := request("POST", clientsURL, fmt.Sprintf(`{"id":%q,%s}`, clientID, clientConfiguration(first)), adminHeaders, http.StatusCreated)

	const verifier = "user-table-oidc-verifier-for-the-browser-journey"
	digest := sha256.Sum256([]byte(verifier))
	start := func(prompt, id string) *http.Response {
		t.Helper()
		query := url.Values{"client_id": {clientID}, "redirect_uri": {redirectURI}, "response_type": {"code"},
			"scope": {"openid profile offline_access"}, "prompt": {prompt}, "state": {id}, "nonce": {id},
			"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}}
		r, _ := request("GET", "/oidc/authorize?"+query.Encode(), "", nil, http.StatusSeeOther)
		return r
	}
	follow := func(r *http.Response, table, path string) *url.URL {
		t.Helper()
		target, err := r.Location()
		if err != nil || target.Host != r.Request.URL.Host || target.Path != "/auth/user-tables/"+table+path {
			t.Fatalf("expected continuation at %s%s", table, path)
		}
		return target
	}
	checkCallback := func(r *http.Response, state string) url.Values {
		t.Helper()
		target, err := r.Location()
		if err != nil || target.Host != "rp.example.test" || target.Path != "/callback" || target.Query().Get("state") != state {
			t.Fatal("invalid OAuth callback")
		}
		return target.Query()
	}
	silent := follow(start("none", "state-silent-one"), first, "/authorize")
	r, _ := request("GET", silent.String(), "", nil, http.StatusSeeOther)
	if checkCallback(r, "state-silent-one").Get("error") != "login_required" {
		t.Fatal("global admin session satisfied a service-table login")
	}

	pending := follow(start("consent", "state-first-flow"), first, "/authorize")

	hiddenValue := func(raw []byte, name string) string {
		t.Helper()
		match := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]+)"`).FindSubmatch(raw)
		if len(match) != 2 {
			t.Fatalf("authorization form field %s is missing", name)
		}
		return string(match[1])
	}
	formAction := func(raw []byte) string {
		t.Helper()
		match := regexp.MustCompile(`<form method="post" action="([^"]+)"`).FindSubmatch(raw)
		if len(match) != 2 {
			t.Fatal("authorization form action is missing")
		}
		return html.UnescapeString(string(match[1]))
	}
	finish := func(pending *url.URL, pass, state, wrongPass string) string {
		t.Helper()
		_, page := request("GET", pending.String(), "", nil, http.StatusOK)
		form := url.Values{"request": {pending.Query().Get("request")}, "method": {"password"}, "identifier": {login},
			"password": {pass}, "csrf_token": {hiddenValue(page, "csrf_token")}}
		if wrongPass != "" {
			form.Set("password", wrongPass)
			_, page := request("POST", formAction(page), form.Encode(), formHeaders, http.StatusOK)
			form.Set("csrf_token", hiddenValue(page, "csrf_token"))
			form.Set("password", pass)
		}
		_, consent := request("POST", formAction(page), form.Encode(), formHeaders, http.StatusOK)
		approval := url.Values{"request": {pending.Query().Get("request")}, "decision": {"allow"}, "csrf_token": {hiddenValue(consent, "csrf_token")}}
		r, _ := request("POST", formAction(consent), approval.Encode(), formHeaders, http.StatusSeeOther)
		query := checkCallback(r, state)
		if query.Get("code") == "" {
			t.Fatalf("authorization failed: %s", query.Get("error"))
		}
		return query.Get("code")
	}
	exchange := func(form url.Values) struct{ Access, Refresh, ID string } {
		t.Helper()
		form.Set("client_id", clientID)
		_, raw := request("POST", "/oidc/token", form.Encode(), formHeaders, http.StatusOK)
		var tokens struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
			ID      string `json:"id_token"`
		}
		if json.Unmarshal(raw, &tokens) != nil || tokens.Access == "" || tokens.Refresh == "" || tokens.ID == "" {
			t.Fatal("OIDC token response did not include access, refresh and ID tokens")
		}
		return struct{ Access, Refresh, ID string }{tokens.Access, tokens.Refresh, tokens.ID}
	}
	redeem := func(code string) struct{ Access, Refresh, ID string } {
		return exchange(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}})
	}
	checkUserInfo := func(access, subject string, status int) {
		t.Helper()
		_, raw := request("GET", "/oidc/userinfo", "", map[string]string{"Authorization": "Bearer " + access}, status)
		if status != http.StatusOK {
			return
		}
		var claims map[string]any
		if json.Unmarshal(raw, &claims) != nil || claims["sub"] != subject || claims["preferred_username"] != login || claims["plan"] != nil {
			t.Fatal("UserInfo did not return the expected source and scoped claims")
		}
	}

	firstTokens := redeem(finish(pending, firstPassword, "state-first-flow", secondPassword))
	checkUserInfo(firstTokens.Access, firstSubject, http.StatusOK)
	firstRefreshed := exchange(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {firstTokens.Refresh}})
	checkUserInfo(firstRefreshed.Access, firstSubject, http.StatusOK)

	// Rebinding changes the authentication source and invalidates prior grants.
	updateHeaders := cloneHeaders(adminHeaders)
	updateHeaders["If-Match"] = created.Header.Get("ETag")
	request("PUT", clientsURL+"/"+clientID, `{"enabled":true,`+clientConfiguration(second)+"}", updateHeaders, http.StatusOK)
	checkUserInfo(firstRefreshed.Access, firstSubject, http.StatusUnauthorized)
	oldRefresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {firstRefreshed.Refresh}, "client_id": {clientID}}
	request("POST", "/oidc/token", oldRefresh.Encode(), formHeaders, http.StatusBadRequest)
	silent = follow(start("none", "state-silent-two"), second, "/authorize")
	r, _ = request("GET", silent.String(), "", nil, http.StatusSeeOther)
	if checkCallback(r, "state-silent-two").Get("error") != "login_required" {
		t.Fatal("another user source satisfied the second table's login")
	}
	secondTokens := redeem(finish(follow(start("consent", "state-second-flow"), second, "/authorize"), secondPassword, "state-second-flow", firstPassword))
	checkUserInfo(secondTokens.Access, secondSubject, http.StatusOK)

	logout := url.Values{"id_token_hint": {firstRefreshed.ID}, "client_id": {clientID}}
	request("GET", "/oidc/logout?"+logout.Encode(), "", nil, http.StatusSeeOther)
	checkUserInfo(firstRefreshed.Access, firstSubject, http.StatusUnauthorized)
	checkUserInfo(secondTokens.Access, secondSubject, http.StatusOK)
	request("GET", "/auth/user-tables/"+first+"/account", "", nil, http.StatusOK)
	request("GET", tables+"_admin", "", adminHeaders, http.StatusOK)

	// An administrator's forced logout also terminates the OIDC session
	// derived from the table session, including its refresh grant.
	accountID := strings.TrimPrefix(secondSubject, "ut:"+second+":")
	request("DELETE", tables+second+"/users/"+accountID+"/sessions", "", adminHeaders, http.StatusNoContent)
	checkUserInfo(secondTokens.Access, secondSubject, http.StatusUnauthorized)
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {secondTokens.Refresh}, "client_id": {clientID}}
	request("POST", "/oidc/token", refresh.Encode(), formHeaders, http.StatusBadRequest)
}
