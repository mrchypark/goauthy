package login

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

// Exercise the real WebAuthn verifier with an independently signed assertion,
// rather than accepting a challenge response as proof of successful login.
func TestApprovalPasskeySignedCompletion(t *testing.T) {
	t.Parallel()
	for _, destination := range []string{"device", "handoff", "account"} {
		for _, mode := range []string{"passkey-only", "password-mfa", "password-mfa-html"} {
			for _, proof := range []string{"valid", "missing-uv", "bad-signature"} {
				t.Run(destination+"/"+mode+"/"+proof, func(t *testing.T) {
					h, db := testHandlerWithDB(t, false)
					subject := "user-1"
					if mode == "passkey-only" {
						subject = "passkey-approval"
						bootstrapPasskeyOnlyUser(t, db, subject, "passkey-owner")
					}
					key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					publicKey, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
					if err != nil {
						t.Fatal(err)
					}
					credentialID := []byte("approval-test-credential")
					b64 := base64.RawURLEncoding.EncodeToString
					credentialJSON, err := json.Marshal(wa.Credential{ID: credentialID, PublicKey: publicKey})
					if err != nil {
						t.Fatal(err)
					}
					envelope, err := testOIDCKeyring(t).SealEnvelope(credentialEnvelopePurpose(subject), credentialJSON)
					if err != nil {
						t.Fatal(err)
					}
					userHandle := []byte(strings.Repeat("u", 32))
					_, err = storage.Execute(context.Background(), db, rhiza.ExecuteRequest{RequestID: "signed-passkey-fixture", Statements: []rhiza.SQLStatement{
						{SQL: `INSERT INTO identity_webauthn_users(subject,user_handle,created_at_unix_ms) VALUES(?,?,0)`, Args: []any{subject, b64(userHandle)}},
						{SQL: `INSERT INTO identity_webauthn_credentials(credential_id,subject,name,credential_json,sign_count,user_verified,registered_at_unix_ms,last_used_at_unix_ms) VALUES(?,?,?, ?,0,1,0,0)`, Args: []any{b64(credentialID), subject, "signed fixture", b64(envelope)}},
					}})
					if err != nil {
						t.Fatal(err)
					}
					code := "AB12CD34"
					saved := approvalLoginInteraction{Purpose: approvalLoginPayload, ForceMFA: true, HandoffID: testHandoffID}
					want := h.issuer + "/account/connection-handoffs/" + testHandoffID
					if destination == "device" {
						saved.HandoffID = ""
						saved.DeviceCode = &code
						want = h.issuer + "/oidc/device/verify?user_code=AB12-CD34"
					}
					if destination == "account" {
						saved.HandoffID = ""
						saved.Account = true
						want = h.issuer + "/"
					}
					cookie, interaction := approvalInteraction(t, h, saved)
					var browserHandler http.Handler
					var browserPath, csrf string
					if mode == "password-mfa-html" {
						switch destination {
						case "device":
							browserPath, browserHandler = "/oidc/device/login?user_code="+code, h.DeviceLoginHandler(true)
						case "handoff":
							browserPath, browserHandler = "/account/connection-login?handoff_id="+testHandoffID, h.ConnectionHandoffLoginHandler(true)
						case "account":
							browserPath, browserHandler = "/account/login", h.AccountLoginHandler(true)
						}
						page := httptest.NewRecorder()
						browserHandler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, browserPath, nil))
						csrfMatch := fedCMCSRFPattern.FindStringSubmatch(page.Body.String())
						if page.Code != http.StatusOK || len(page.Result().Cookies()) == 0 || len(csrfMatch) != 2 {
							t.Fatalf("login page=%d %s", page.Code, page.Body.String())
						}
						cookie, interaction, csrf = page.Result().Cookies()[0], interactionToken(t, page.Body.String()), csrfMatch[1]
					}
					body, _ := json.Marshal(map[string]any{"username": "passkey-owner", "purpose": map[string]string{"Login": interaction}})
					request := httptest.NewRequest(http.MethodPost, "/auth/v1/users/webauthn_start", strings.NewReader(string(body)))
					request.Header.Set("Content-Type", "application/json")
					request.AddCookie(cookie)
					start := httptest.NewRecorder()
					if strings.HasPrefix(mode, "password-mfa") {
						password := postLogin(cookie, interaction, "alice", "correct password")
						if mode == "password-mfa-html" {
							form := url.Values{"interaction": {interaction}, "csrf_token": {csrf}, "username": {"alice"}, "password": {"correct password"}}
							password = httptest.NewRequest(http.MethodPost, strings.SplitN(browserPath, "?", 2)[0], strings.NewReader(form.Encode()))
							password.Header.Set("Content-Type", "application/x-www-form-urlencoded")
							password.Header.Set("Accept", "text/html")
							password.AddCookie(cookie)
							browserHandler.ServeHTTP(start, password)
						} else {
							h.Login(start, password)
						}
					} else {
						h.WebAuthnStart(start, request)
					}
					if start.Code != http.StatusOK {
						t.Fatalf("start=%d %s", start.Code, start.Body.String())
					}
					var challenge struct {
						Code string                       `json:"code"`
						RCR  protocol.CredentialAssertion `json:"rcr"`
					}
					challengeBody := start.Body.Bytes()
					if mode == "password-mfa-html" {
						body := start.Body.String()
						marker := "try{await finishPasskey("
						begin := strings.Index(body, marker)
						if !strings.HasPrefix(start.Header().Get("Content-Type"), "text/html") || !strings.Contains(body, `id="passkey-challenge-btn"`) || begin < 0 || len(start.Result().Cookies()) != 0 {
							t.Fatalf("invalid MFA challenge page: %d %s", start.Code, body)
						}
						begin += len(marker)
						end := strings.Index(body[begin:], ");")
						if end < 0 {
							t.Fatal("malformed MFA challenge")
						}
						challengeBody = []byte(body[begin : begin+end])
						if _, err := h.browser.LoadAuthorizationInteractionReadOnly(context.Background(), cookie.Value, interaction); err != nil {
							t.Fatalf("password step consumed interaction: %v", err)
						}
					}
					if err := json.Unmarshal(challengeBody, &challenge); err != nil || challenge.Code == "" {
						t.Fatal(err)
					}
					clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": b64(challenge.RCR.Response.Challenge), "origin": h.issuer, "crossOrigin": false})
					rpHash := sha256.Sum256([]byte("localhost"))
					flags := byte(5) // User presence and verification.
					if proof == "missing-uv" {
						flags = 1
					}
					authenticatorData := append(rpHash[:], flags, 0, 0, 0, 1)
					clientHash := sha256.Sum256(clientData)
					signed := append(append([]byte{}, authenticatorData...), clientHash[:]...)
					digest := sha256.Sum256(signed)
					signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
					if err != nil {
						t.Fatal(err)
					}
					if proof == "bad-signature" {
						signature[len(signature)-1] ^= 1
					}
					assertion, _ := json.Marshal(map[string]any{"id": b64(credentialID), "rawId": b64(credentialID), "type": "public-key", "response": map[string]string{"authenticatorData": b64(authenticatorData), "clientDataJSON": b64(clientData), "signature": b64(signature), "userHandle": b64(userHandle)}})
					finish := func() *httptest.ResponseRecorder {
						form := url.Values{"code": {challenge.Code}, "data": {string(assertion)}}
						r := httptest.NewRequest(http.MethodPost, "/auth/v1/users/webauthn_finish", strings.NewReader(form.Encode()))
						r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						r.AddCookie(cookie)
						w := httptest.NewRecorder()
						h.WebAuthnFinish(w, r)
						return w
					}
					result := finish()
					if proof != "valid" {
						if result.Code != http.StatusUnauthorized || result.Header().Get("Location") != "" || len(result.Result().Cookies()) != 0 {
							t.Fatalf("invalid proof authenticated: %d %s", result.Code, result.Body.String())
						}
						return
					}
					if result.Code != http.StatusSeeOther || result.Header().Get("Location") != want {
						t.Fatalf("finish=%d location=%q body=%s", result.Code, result.Header().Get("Location"), result.Body.String())
					}
					authenticated := false
					for _, c := range result.Result().Cookies() {
						session, err := h.browser.LoadSession(context.Background(), c.Value)
						if err == nil && session.Authenticated() {
							authenticated = true
							if session.Subject != subject || session.AuthenticationMethod != "mfa" {
								t.Fatalf("wrong authentication: %+v", session)
							}
						}
					}
					if !authenticated {
						t.Fatal("missing authenticated browser session")
					}
					replay := finish()
					if replay.Code != http.StatusForbidden && replay.Code != http.StatusUnauthorized {
						t.Fatalf("replay=%d", replay.Code)
					}
				})
			}
		}
	}
}

func TestForcedMFAHTMLPasskeyFinishesAtOAuthCallback(t *testing.T) {
	t.Parallel()
	h, db := testHandlerWithDB(t, true)
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: key.X.FillBytes(make([]byte, 32)), -3: key.Y.FillBytes(make([]byte, 32))})
	if err != nil {
		t.Fatal(err)
	}
	credentialID := []byte("oauth-mfa-test-credential")
	credentialJSON, err := json.Marshal(wa.Credential{ID: credentialID, PublicKey: publicKey})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := testOIDCKeyring(t).SealEnvelope(credentialEnvelopePurpose("user-1"), credentialJSON)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	userHandle := []byte(strings.Repeat("u", 32))
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "oauth-mfa-passkey-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO identity_webauthn_users(subject,user_handle,created_at_unix_ms) VALUES('user-1',?,0)`, Args: []any{b64(userHandle)}},
		{SQL: `INSERT INTO identity_webauthn_credentials(credential_id,subject,name,credential_json,sign_count,user_verified,registered_at_unix_ms,last_used_at_unix_ms) VALUES(?,'user-1','key',?,0,1,0,0)`, Args: []any{b64(credentialID), b64(envelope)}},
	}}); err != nil {
		t.Fatal(err)
	}

	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	init := page.Result().Cookies()[0]
	interaction := interactionToken(t, page.Body.String())
	password := postLogin(init, interaction, "alice", "correct password")
	password.Header.Set("Accept", "text/html")
	challengePage := httptest.NewRecorder()
	h.Login(challengePage, password)
	if challengePage.Code != http.StatusOK || !strings.Contains(challengePage.Header().Get("Content-Type"), "text/html") || strings.Contains(challengePage.Body.String(), "loginForm.addEventListener('submit'") {
		t.Fatalf("challenge response status=%d headers=%v body=%s", challengePage.Code, challengePage.Header(), challengePage.Body.String())
	}
	start := strings.Index(challengePage.Body.String(), "try{await finishPasskey(")
	if start < 0 {
		t.Fatal("HTML response omitted the WebAuthn challenge")
	}
	start += len("try{await finishPasskey(")
	end := strings.Index(challengePage.Body.String()[start:], ");")
	if end < 0 {
		t.Fatal("HTML response has malformed WebAuthn challenge")
	}
	var challenge struct {
		Code string                       `json:"code"`
		RCR  protocol.CredentialAssertion `json:"rcr"`
	}
	if err := json.Unmarshal([]byte(challengePage.Body.String()[start:start+end]), &challenge); err != nil || challenge.Code == "" {
		t.Fatalf("decode challenge=%v err=%v", challenge, err)
	}

	clientData, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": b64(challenge.RCR.Response.Challenge), "origin": h.issuer, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte("localhost"))
	authenticatorData := append(rpHash[:], byte(5), 0, 0, 0, 1)
	clientHash := sha256.Sum256(clientData)
	signed := append(append([]byte{}, authenticatorData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := json.Marshal(map[string]any{"id": b64(credentialID), "rawId": b64(credentialID), "type": "public-key", "response": map[string]string{"authenticatorData": b64(authenticatorData), "clientDataJSON": b64(clientData), "signature": b64(signature), "userHandle": b64(userHandle)}})
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"code": {challenge.Code}, "data": {string(assertion)}}
	finish := httptest.NewRequest(http.MethodPost, "/auth/v1/users/webauthn_finish", strings.NewReader(form.Encode()))
	finish.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	finish.AddCookie(init)
	result := httptest.NewRecorder()
	h.WebAuthnFinish(result, finish)
	location, err := url.Parse(result.Header().Get("Location"))
	if err != nil || result.Code != http.StatusSeeOther || location.Scheme+"://"+location.Host+location.Path != authorizeValues().Get("redirect_uri") || location.Query().Get("state") != strings.Repeat("s", 32) || location.Query().Get("code") == "" || strings.Contains(location.Path, "dashboard") {
		t.Fatalf("MFA finish status=%d location=%q err=%v body=%s", result.Code, result.Header().Get("Location"), err, result.Body.String())
	}
}
