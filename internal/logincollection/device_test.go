package logincollection

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/device"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestTableDeviceReviewRequiresOwnSessionAndResumesAfterLogin(t *testing.T) {
	s, ctx := testStore(t)
	input := emailCollection()
	enabled := true
	input.OIDCEnabled = &enabled
	if _, err := s.CreateDefinition(ctx, input, allowAll()); err != nil {
		t.Fatal(err)
	}
	user, err := s.Register(ctx, "members", RegistrationInput{Identifier: "device@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Device"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "table-device-client", SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('table-device','generation',1,1,0,'{"user_table_id":"members"}',0)`})
	if err != nil {
		t.Fatal(err)
	}
	ds := device.NewStore(s.db)
	grant, err := ds.CreateWithBinding(ctx, "table-device", []string{"openid"}, device.ClientBinding{ID: "table-device", Generation: "generation", Revision: 1, UserTableID: "members"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	dh, err := device.NewHandler(ds, "https://id.example.test", func(*http.Request, string, []string) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/user-tables/{collection}/device/verify", h.DeviceVerificationHandler(ds, dh))
	mux.HandleFunc("POST /auth/user-tables/{collection}/device/verify", h.DeviceVerificationHandler(ds, dh))
	mux.HandleFunc("GET /auth/user-tables/{collection}/account", h.DeviceAccountPage(ds))
	target := "https://id.example.test/auth/user-tables/members/device/verify?user_code=" + url.QueryEscape(grant.UserCode)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/auth/user-tables/members/login" {
		t.Fatalf("login redirect=%d %s", w.Code, w.Body.String())
	}
	continuation := cookieValue(w.Result().Cookies(), deviceContinuationCookie+"members")
	if continuation == "" {
		t.Fatal("missing continuation")
	}
	r := httptest.NewRequest("GET", "https://id.example.test/auth/user-tables/members/account", nil)
	r.AddCookie(&http.Cookie{Name: h.sessionCookieName("members"), Value: login.Token})
	r.AddCookie(&http.Cookie{Name: deviceContinuationCookie + "members", Value: continuation})
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "/device/verify?user_code=") {
		t.Fatalf("resume=%d %s", w.Code, w.Body.String())
	}
	r = httptest.NewRequest("GET", target, nil)
	r.AddCookie(&http.Cookie{Name: h.sessionCookieName("members"), Value: login.Token})
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "table-device") {
		t.Fatalf("review=%d %s", w.Code, w.Body.String())
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(csrf) != 2 {
		t.Fatal("missing reviewed CSRF")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !strings.HasPrefix(cookies[0].Name, "goauthy_table_device_csrf_members_") || cookies[0].Path != "/auth/user-tables/members/device" {
		t.Fatalf("table CSRF cookie=%v", cookies)
	}
	parallel, err := ds.CreateWithBinding(ctx, "table-device", []string{"openid"}, device.ClientBinding{ID: "table-device", Generation: "generation", Revision: 1, UserTableID: "members"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	second := httptest.NewRequest("GET", "https://id.example.test/auth/user-tables/members/device/verify?user_code="+url.QueryEscape(parallel.UserCode), nil)
	second.AddCookie(&http.Cookie{Name: h.sessionCookieName("members"), Value: login.Token})
	secondResponse := httptest.NewRecorder()
	mux.ServeHTTP(secondResponse, second)
	parallelCookies := secondResponse.Result().Cookies()
	if secondResponse.Code != 200 || len(parallelCookies) != 1 || parallelCookies[0].Name == cookies[0].Name {
		t.Fatalf("parallel review cookies=%v status=%d", parallelCookies, secondResponse.Code)
	}
	cookies = append(cookies, parallelCookies...)
	form := url.Values{"csrf_token": {csrf[1]}, "user_code": {grant.UserCode}, "action": {"approve"}}
	r = httptest.NewRequest("POST", "https://id.example.test/auth/user-tables/members/device/verify", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: h.sessionCookieName("members"), Value: login.Token})
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Device approved") {
		t.Fatalf("approve=%d %s", w.Code, w.Body.String())
	}
	polled, err := ds.Poll(ctx, grant.DeviceCode, "table-device", time.Now().UTC())
	if err != nil || polled.Status != device.StatusClaimed || polled.UserTableID != "members" || polled.SourceSessionDigest == "" {
		t.Fatalf("poll=%+v err=%v", polled, err)
	}
}
