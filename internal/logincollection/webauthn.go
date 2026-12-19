package logincollection

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
	"github.com/mrchypark/goauthy/internal/passkey"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const tableWebAuthnCeremonyTTL = time.Minute

const accountManagementMFAClientID = "account_management"
const accountManagementMFAPurpose = "account_management"

type WebAuthnCredential struct {
	Name         string    `json:"name"`
	Registered   time.Time `json:"registered_at"`
	LastUsed     time.Time `json:"last_used_at"`
	UserVerified bool      `json:"user_verified"`
}

type tableWebAuthn struct {
	rp                  *wa.WebAuthn
	key                 cipher.AEAD
	previous            cipher.AEAD
	ttl                 time.Duration
	attestationRequired bool
}

type tableWebAuthnAccount struct {
	handle        []byte
	name          string
	credentials   []wa.Credential
	versionByID   map[string]int64
	signCountByID map[string]int64
}

func (a tableWebAuthnAccount) WebAuthnID() []byte                   { return a.handle }
func (a tableWebAuthnAccount) WebAuthnName() string                 { return a.name }
func (a tableWebAuthnAccount) WebAuthnDisplayName() string          { return a.name }
func (a tableWebAuthnAccount) WebAuthnCredentials() []wa.Credential { return a.credentials }

func (s *Store) ConfigureWebAuthn(cfg passkey.Config) error {
	if s == nil || cfg.RPID == "" || cfg.RPDisplayName == "" || len(cfg.Origins) == 0 || len(cfg.CookieKey) != 32 {
		return ErrInvalid
	}
	for _, origin := range cfg.Origins {
		u, err := url.Parse(origin)
		if err != nil || u.User != nil || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && u.Hostname() != "localhost") || (u.Hostname() != cfg.RPID && !strings.HasSuffix(u.Hostname(), "."+cfg.RPID)) {
			return ErrInvalid
		}
	}
	block, err := aes.NewCipher(append([]byte(nil), cfg.CookieKey...))
	if err != nil {
		return ErrInvalid
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return ErrInvalid
	}
	var previous cipher.AEAD
	if len(cfg.PreviousCookieKey) == 32 {
		previousBlock, err := aes.NewCipher(append([]byte(nil), cfg.PreviousCookieKey...))
		if err != nil {
			return ErrInvalid
		}
		previous, err = cipher.NewGCM(previousBlock)
		if err != nil {
			return ErrInvalid
		}
	}
	attestation := protocol.PreferNoAttestation
	if cfg.AttestationRequired {
		if cfg.MDS == nil {
			return ErrInvalid
		}
		attestation = protocol.PreferDirectAttestation
	}
	rp, err := wa.New(&wa.Config{
		RPID:                  cfg.RPID,
		RPDisplayName:         cfg.RPDisplayName,
		RPOrigins:             append([]string(nil), cfg.Origins...),
		AttestationPreference: attestation,
		MDS:                   cfg.MDS,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
	})
	if err != nil {
		return ErrInvalid
	}
	ttl := cfg.CeremonyTTL
	if ttl <= 0 {
		ttl = tableWebAuthnCeremonyTTL
	}
	s.webauthn = &tableWebAuthn{rp: rp, key: aead, previous: previous, ttl: ttl, attestationRequired: cfg.AttestationRequired}
	return nil
}

func (s *Store) WebAuthnEnabled() bool {
	return s != nil && s.webauthn != nil
}

func validPasskeyName(name string) bool {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 64 {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

func (s *Store) webauthnDefinition(ctx context.Context, collectionID string) (Definition, error) {
	d, err := s.PublicDefinition(ctx, collectionID)
	if err != nil || s.webauthn == nil || !slices.Contains(d.AuthMethods, "passkey") {
		return Definition{}, ErrUnauthorized
	}
	return d, nil
}

func (s *Store) webAuthnAccount(ctx context.Context, collectionID, userID, username string, create bool) (tableWebAuthnAccount, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  "SELECT user_handle FROM login_collection_webauthn_users WHERE collection_id=? AND user_id=?",
		Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return tableWebAuthnAccount{}, err
	}
	if len(result.Rows) == 0 && create {
		handle, err := randomBytes(32)
		if err != nil {
			return tableWebAuthnAccount{}, ErrInvalid
		}
		encoded := base64.RawURLEncoding.EncodeToString(handle)
		_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
			RequestID: "login-collection-webauthn-user-" + randomID(),
			SQL:       "INSERT OR IGNORE INTO login_collection_webauthn_users(collection_id,user_id,user_handle,created_at_unix_ms) VALUES(?,?,?,?)",
			Args:      []any{collectionID, userID, encoded, s.now().UTC().UnixMilli()},
		})
		if err != nil {
			return tableWebAuthnAccount{}, err
		}
		result, err = s.db.Query(ctx, rhiza.QueryRequest{
			SQL:  "SELECT user_handle FROM login_collection_webauthn_users WHERE collection_id=? AND user_id=?",
			Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable,
		})
		if err != nil {
			return tableWebAuthnAccount{}, err
		}
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		return tableWebAuthnAccount{}, ErrNotFound
	}
	encodedHandle, ok := result.Rows[0][0].(string)
	if !ok {
		return tableWebAuthnAccount{}, ErrInvalid
	}
	handle, err := base64.RawURLEncoding.DecodeString(encodedHandle)
	if err != nil || len(handle) != 32 {
		return tableWebAuthnAccount{}, ErrInvalid
	}
	account := tableWebAuthnAccount{
		handle:        handle,
		name:          username,
		versionByID:   make(map[string]int64),
		signCountByID: make(map[string]int64),
	}
	rows, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  "SELECT credential_id,credential_json,sign_count,credential_version FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=?",
		Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return tableWebAuthnAccount{}, err
	}
	for _, row := range rows.Rows {
		if len(row) != 4 {
			return tableWebAuthnAccount{}, ErrInvalid
		}
		credentialID, okID := row[0].(string)
		storedJSON, okJSON := row[1].(string)
		signCount, okSign := row[2].(int64)
		version, okVersion := row[3].(int64)
		if !okID || !okJSON || !okSign || !okVersion {
			return tableWebAuthnAccount{}, ErrInvalid
		}
		sealed, err := base64.RawURLEncoding.DecodeString(storedJSON)
		if err != nil {
			return tableWebAuthnAccount{}, ErrInvalid
		}
		plain, err := s.openWebAuthnValue(sealed, credentialAAD(collectionID, userID))
		if err != nil {
			return tableWebAuthnAccount{}, ErrInvalid
		}
		var credential wa.Credential
		if json.Unmarshal(plain, &credential) != nil || base64.RawURLEncoding.EncodeToString(credential.ID) != credentialID {
			return tableWebAuthnAccount{}, ErrInvalid
		}
		account.credentials = append(account.credentials, credential)
		account.versionByID[credentialID] = version
		account.signCountByID[credentialID] = signCount
	}
	return account, nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

func (s *Store) sealWebAuthnValue(plain, aad []byte) ([]byte, error) {
	nonce, err := randomBytes(s.webauthn.key.NonceSize())
	if err != nil {
		return nil, err
	}
	return append(nonce, s.webauthn.key.Seal(nil, nonce, plain, aad)...), nil
}

func (s *Store) openWebAuthnValue(value, aad []byte) ([]byte, error) {
	if len(value) < s.webauthn.key.NonceSize() {
		return nil, ErrInvalid
	}
	nonceSize := s.webauthn.key.NonceSize()
	plain, err := s.webauthn.key.Open(nil, value[:nonceSize], value[nonceSize:], aad)
	if err != nil && s.webauthn.previous != nil && len(value) >= s.webauthn.previous.NonceSize() {
		previousSize := s.webauthn.previous.NonceSize()
		plain, err = s.webauthn.previous.Open(nil, value[:previousSize], value[previousSize:], aad)
	}
	return plain, err
}

func credentialAAD(collectionID, userID string) []byte {
	return []byte("goauthy/login-collection/webauthn/credential/" + collectionID + "\x00" + userID)
}

func ceremonyAAD(collectionID, userID, digest string) []byte {
	return []byte("goauthy/login-collection/webauthn/ceremony/" + collectionID + "\x00" + userID + "\x00" + digest)
}

func (s *Store) saveWebAuthnCeremony(ctx context.Context, collectionID, purpose, userID, name, sessionDigest string, state *wa.SessionData) (string, time.Time, error) {
	if purpose == "register" && !validPasskeyName(name) {
		return "", time.Time{}, ErrInvalid
	}
	code, _, err := newToken()
	if err != nil {
		return "", time.Time{}, ErrInvalid
	}
	digest, err := tokenDigest(code)
	if err != nil {
		return "", time.Time{}, ErrInvalid
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return "", time.Time{}, ErrInvalid
	}
	sealed, err := s.sealWebAuthnValue(raw, ceremonyAAD(collectionID, userID, digest))
	if err != nil {
		return "", time.Time{}, ErrInvalid
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	expires := now.Add(s.webauthn.ttl)
	var nameValue any
	if name != "" {
		nameValue = name
	}
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "table-wa-ceremony-" + digest,
		Statements: []rhiza.SQLStatement{
			{SQL: "DELETE FROM login_collection_webauthn_ceremonies WHERE code_digest IN (SELECT code_digest FROM login_collection_webauthn_ceremonies WHERE expires_at_unix_ms<=? ORDER BY expires_at_unix_ms LIMIT 64)", Args: []any{now.UnixMilli()}},
			{SQL: "INSERT INTO login_collection_webauthn_ceremonies(code_digest,collection_id,purpose,user_id,passkey_name,session_digest,session_json,expires_at_unix_ms) VALUES(?,?,?,?,?,?,?,?)", Args: []any{digest, collectionID, purpose, userID, nameValue, sessionDigest, base64.RawURLEncoding.EncodeToString(sealed), expires.UnixMilli()}},
		},
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return code, expires, nil
}

type webAuthnCeremony struct {
	digest     string
	collection string
	userID     string
	name       string
	session    string
	state      wa.SessionData
	expiresAt  time.Time
}

func (s *Store) loadWebAuthnCeremony(ctx context.Context, collectionID, purpose, userID, sessionDigest, code string) (webAuthnCeremony, error) {
	digest, err := tokenDigest(code)
	if err != nil || len(sessionDigest) != 43 {
		return webAuthnCeremony{}, ErrInvalid
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  "SELECT purpose,user_id,COALESCE(passkey_name,''),session_json,expires_at_unix_ms,consumed_attempt FROM login_collection_webauthn_ceremonies WHERE code_digest=? AND collection_id=? AND session_digest=?",
		Args: []any{digest, collectionID, sessionDigest}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return webAuthnCeremony{}, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 6 {
		return webAuthnCeremony{}, ErrNotFound
	}
	row := result.Rows[0]
	storedPurpose, okPurpose := row[0].(string)
	storedUser, okUser := row[1].(string)
	storedName, okName := row[2].(string)
	sealedValue, okSealed := row[3].(string)
	expiresUnix, okExpires := row[4].(int64)
	if !okPurpose || storedPurpose != purpose || !okUser || (userID != "" && storedUser != userID) || !okName || !okSealed || !okExpires {
		return webAuthnCeremony{}, ErrInvalid
	}
	if row[5] != nil || expiresUnix <= s.now().UTC().UnixMilli() {
		return webAuthnCeremony{}, ErrInvalid
	}
	sealed, err := base64.RawURLEncoding.DecodeString(sealedValue)
	if err != nil {
		return webAuthnCeremony{}, ErrInvalid
	}
	plain, err := s.openWebAuthnValue(sealed, ceremonyAAD(collectionID, storedUser, digest))
	if err != nil {
		return webAuthnCeremony{}, ErrInvalid
	}
	var state wa.SessionData
	if json.Unmarshal(plain, &state) != nil {
		return webAuthnCeremony{}, ErrInvalid
	}
	return webAuthnCeremony{digest: digest, collection: collectionID, userID: storedUser, name: storedName, session: sessionDigest, state: state, expiresAt: time.UnixMilli(expiresUnix).UTC()}, nil
}

func (s *Store) BeginWebAuthnRegistration(ctx context.Context, collectionID string, user User, name, sessionDigest string) (*protocol.CredentialCreation, string, time.Time, error) {
	name = strings.TrimSpace(name)
	if s.webauthn == nil || !validPasskeyName(name) || len(sessionDigest) != 43 {
		return nil, "", time.Time{}, ErrInvalid
	}
	definition, err := s.webauthnDefinition(ctx, collectionID)
	if err != nil {
		return nil, "", time.Time{}, ErrUnauthorized
	}
	if !s.hasReauth(ctx, collectionID, user.ID, sessionDigest) {
		return nil, "", time.Time{}, ErrUnauthorized
	}
	lifecycle, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT ever_enrolled,recovery_pending,recovery_until_unix_ms FROM login_collection_mfa_lifecycle WHERE collection_id=? AND user_id=?`, Args: []any{collectionID, user.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return nil, "", time.Time{}, err
	}
	if len(lifecycle.Rows) > 0 {
		if len(lifecycle.Rows) != 1 || len(lifecycle.Rows[0]) != 3 {
			return nil, "", time.Time{}, ErrInvalid
		}
		ever, ok1 := lifecycle.Rows[0][0].(int64)
		recovery, ok2 := lifecycle.Rows[0][1].(int64)
		until, ok3 := lifecycle.Rows[0][2].(int64)
		if !ok1 || !ok2 || !ok3 {
			return nil, "", time.Time{}, ErrInvalid
		}
		if ever == 1 && !(recovery == 1 && until > s.now().UTC().UnixMilli()) {
			valid, err := s.MFAEvidenceValid(ctx, collectionID, user.ID, sessionDigest, accountManagementMFAClientID, accountManagementMFAPurpose, definition.Revision)
			if err != nil || !valid {
				return nil, "", time.Time{}, ErrUnauthorized
			}
		}
	}
	account, err := s.webAuthnAccount(ctx, collectionID, user.ID, user.Identifier, true)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	options, state, err := s.webauthn.rp.BeginRegistration(account, wa.WithExclusions(wa.Credentials(account.credentials).CredentialDescriptors()))
	if err != nil {
		return nil, "", time.Time{}, ErrInvalid
	}
	code, expires, err := s.saveWebAuthnCeremony(ctx, collectionID, "register", user.ID, name, sessionDigest, state)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return options, code, expires, nil
}

func (s *Store) FinishWebAuthnRegistration(ctx context.Context, collectionID, userID, sessionDigest, code string, r *http.Request) error {
	if s.webauthn == nil {
		return ErrInvalid
	}
	ceremony, err := s.loadWebAuthnCeremony(ctx, collectionID, "register", userID, sessionDigest, code)
	if err != nil {
		return err
	}
	definition, err := s.webauthnDefinition(ctx, collectionID)
	if err != nil {
		return err
	}
	name := ceremony.name
	if !s.hasReauth(ctx, collectionID, userID, sessionDigest) {
		return ErrUnauthorized
	}
	user, err := s.UserByID(ctx, collectionID, userID)
	if err != nil {
		return ErrUnauthorized
	}
	account, err := s.webAuthnAccount(ctx, collectionID, userID, user.Identifier, false)
	if err != nil {
		return err
	}
	credential, err := s.webauthn.rp.FinishRegistration(account, ceremony.state, r)
	if err != nil {
		return ErrInvalid
	}
	if s.webauthn.attestationRequired && (credential.AttestationType == "" ||
		credential.AttestationType == string(metadata.None) ||
		!slices.ContainsFunc(credential.Authenticator.AAGUID, func(b byte) bool { return b != 0 })) {
		return ErrInvalid
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		return ErrInvalid
	}
	sealed, err := s.sealWebAuthnValue(raw, credentialAAD(collectionID, userID))
	if err != nil {
		return ErrInvalid
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	now := s.now().UTC().Truncate(time.Millisecond)
	attempt, err := randomToken(16)
	if err != nil {
		return ErrInvalid
	}
	one := int64(1)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "table-wa-register-" + attempt,
		Statements: []rhiza.SQLStatement{
			consumeReauth(collectionID, userID, sessionDigest, now),
			{SQL: "UPDATE login_collection_webauthn_ceremonies SET consumed_attempt=?,consumed_at_unix_ms=? WHERE code_digest=? AND collection_id=? AND purpose='register' AND user_id=? AND passkey_name=? AND session_digest=? AND consumed_attempt IS NULL AND expires_at_unix_ms>? AND EXISTS (SELECT 1 FROM login_collection_sessions s WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>?) AND EXISTS (SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.id=? AND d.id=? AND u.disabled=0 AND d.enabled=1 AND d.revision=?) AND (NOT EXISTS(SELECT 1 FROM login_collection_mfa_lifecycle l WHERE l.collection_id=? AND l.user_id=?) OR EXISTS(SELECT 1 FROM login_collection_mfa_lifecycle l WHERE l.collection_id=? AND l.user_id=? AND (l.ever_enrolled=0 OR (l.recovery_pending=1 AND l.recovery_until_unix_ms>?) OR EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_definitions d ON d.id=e.collection_id WHERE e.collection_id=? AND e.user_id=? AND e.session_digest=? AND e.client_id=? AND e.purpose=? AND e.policy_revision=? AND e.mfa_epoch=l.epoch AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>? AND (" + storage.UserTableMFASourceGuard() + "))))) AND NOT EXISTS (SELECT 1 FROM login_collection_webauthn_credentials c WHERE c.collection_id=? AND c.user_id=? AND (c.credential_id=? OR c.name=?))", Args: []any{attempt, now.UnixMilli(), ceremony.digest, collectionID, userID, name, sessionDigest, now.UnixMilli(), sessionDigest, collectionID, userID, now.UnixMilli(), userID, collectionID, definition.Revision, collectionID, userID, collectionID, userID, now.UnixMilli(), collectionID, userID, sessionDigest, accountManagementMFAClientID, accountManagementMFAPurpose, definition.Revision, now.UnixMilli(), collectionID, userID, credentialID, name}, ExpectedRowsAffected: &one},
			{SQL: "INSERT INTO login_collection_webauthn_credentials(collection_id,user_id,credential_id,name,credential_json,sign_count,user_verified,credential_version,registered_at_unix_ms,last_used_at_unix_ms) SELECT ?,?,?,?,?,?,?,0,?,? WHERE EXISTS (SELECT 1 FROM login_collection_webauthn_ceremonies WHERE code_digest=? AND consumed_attempt=? AND collection_id=? AND user_id=?)", Args: []any{collectionID, userID, credentialID, name, base64.RawURLEncoding.EncodeToString(sealed), int64(credential.Authenticator.SignCount), boolInt(credential.Flags.UserVerified), now.UnixMilli(), now.UnixMilli(), ceremony.digest, attempt, collectionID, userID}, ExpectedRowsAffected: &one},
			{SQL: `INSERT OR REPLACE INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,recovery_pending,recovery_until_unix_ms,updated_at_unix_ms)
				SELECT ?,?,COALESCE((SELECT epoch+1 FROM login_collection_mfa_lifecycle WHERE collection_id=? AND user_id=?),1),1,0,0,?
				WHERE EXISTS(SELECT 1 FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=? AND credential_id=?)`, Args: []any{collectionID, userID, collectionID, userID, now.UnixMilli(), collectionID, userID, credentialID}},
		},
	})
	if err != nil || result.RowsAffected < 2 {
		return ErrConflict
	}
	return nil
}

func (s *Store) BeginWebAuthnLogin(ctx context.Context, collectionID, flowDigest string) (*protocol.CredentialAssertion, string, time.Time, error) {
	if len(flowDigest) != 43 {
		return nil, "", time.Time{}, ErrInvalid
	}
	if _, err := s.webauthnDefinition(ctx, collectionID); err != nil {
		return nil, "", time.Time{}, err
	}
	options, state, err := s.webauthn.rp.BeginDiscoverableLogin(wa.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", time.Time{}, ErrInvalid
	}
	code, expires, err := s.saveWebAuthnCeremony(ctx, collectionID, "login", "", "", flowDigest, state)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return options, code, expires, nil
}

func (s *Store) FinishWebAuthnLogin(ctx context.Context, collectionID, flowDigest, code string, r *http.Request) (LoginSession, error) {
	return s.finishWebAuthnAssertion(ctx, collectionID, flowDigest, code, "", "", r)
}

func (s *Store) finishWebAuthnAssertion(ctx context.Context, collectionID, flowDigest, code, reauthUser, reauthDigest string, r *http.Request) (LoginSession, error) {
	definition, err := s.webauthnDefinition(ctx, collectionID)
	if err != nil {
		return LoginSession{}, err
	}
	ceremony, err := s.loadWebAuthnCeremony(ctx, collectionID, "login", "", flowDigest, code)
	if err != nil {
		return LoginSession{}, err
	}
	var user User
	var account tableWebAuthnAccount
	resolve := func(_, handle []byte) (wa.User, error) {
		result, err := s.db.Query(ctx, rhiza.QueryRequest{
			SQL:  "SELECT user_id FROM login_collection_webauthn_users WHERE collection_id=? AND user_handle=?",
			Args: []any{collectionID, base64.RawURLEncoding.EncodeToString(handle)}, Consistency: rhiza.ConsistencyLinearizable,
		})
		if err != nil || len(result.Rows) != 1 {
			return nil, ErrUnauthorized
		}
		userID, ok := result.Rows[0][0].(string)
		if !ok || (reauthUser != "" && userID != reauthUser) {
			return nil, ErrUnauthorized
		}
		user, err = s.UserByID(ctx, collectionID, userID)
		if err != nil || user.Disabled {
			return nil, ErrUnauthorized
		}
		account, err = s.webAuthnAccount(ctx, collectionID, user.ID, user.Identifier, false)
		return account, err
	}
	_, credential, err := s.webauthn.rp.FinishPasskeyLogin(resolve, ceremony.state, r)
	if err != nil {
		return LoginSession{}, ErrUnauthorized
	}
	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)
	old, okOld := account.signCountByID[credentialID]
	version, okVersion := account.versionByID[credentialID]
	if !okOld || !okVersion || (old > 0 && int64(credential.Authenticator.SignCount) <= old) {
		return LoginSession{}, ErrInvalid
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		return LoginSession{}, ErrInvalid
	}
	sealed, err := s.sealWebAuthnValue(raw, credentialAAD(collectionID, user.ID))
	if err != nil {
		return LoginSession{}, ErrInvalid
	}
	token, tokenDigestValue, err := newToken()
	if err != nil {
		return LoginSession{}, err
	}
	now := s.now().UTC().Truncate(time.Millisecond)
	expires := now.Add(24 * time.Hour)
	attempt, err := randomToken(16)
	if err != nil {
		return LoginSession{}, ErrInvalid
	}
	one := int64(1)
	statements := []rhiza.SQLStatement{
		{SQL: "UPDATE login_collection_webauthn_ceremonies SET consumed_attempt=?,consumed_at_unix_ms=? WHERE code_digest=? AND collection_id=? AND purpose='login' AND user_id='' AND session_digest=? AND consumed_attempt IS NULL AND expires_at_unix_ms>? AND EXISTS (SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.id=? AND d.id=? AND u.disabled=0 AND d.enabled=1 AND d.revision=?)", Args: []any{attempt, now.UnixMilli(), ceremony.digest, collectionID, flowDigest, now.UnixMilli(), user.ID, collectionID, definition.Revision}, ExpectedRowsAffected: &one},
		{SQL: "UPDATE login_collection_webauthn_credentials SET credential_json=?,sign_count=?,credential_version=credential_version+1,last_used_at_unix_ms=? WHERE collection_id=? AND user_id=? AND credential_id=? AND sign_count=? AND credential_version=? AND EXISTS (SELECT 1 FROM login_collection_webauthn_ceremonies WHERE code_digest=? AND consumed_attempt=?)", Args: []any{base64.RawURLEncoding.EncodeToString(sealed), int64(credential.Authenticator.SignCount), now.UnixMilli(), collectionID, user.ID, credentialID, old, version, ceremony.digest, attempt}, ExpectedRowsAffected: &one},
	}
	if reauthDigest != "" {
		_, managementProofDigest, proofErr := newToken()
		if proofErr != nil {
			return LoginSession{}, ErrInvalid
		}
		statements = append(statements, reauthGrant(collectionID, user.ID, reauthDigest, now))
		statements = append(statements, rhiza.SQLStatement{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch)
			SELECT ?,?,?,?,?,?,?,?, ?,l.epoch FROM login_collection_mfa_lifecycle l JOIN login_collection_definitions d ON d.id=l.collection_id
			WHERE l.collection_id=? AND l.user_id=? AND d.revision=? AND d.enabled=1
			AND EXISTS(SELECT 1 FROM login_collection_webauthn_ceremonies c WHERE c.code_digest=? AND c.consumed_attempt=?)`, Args: []any{managementProofDigest, collectionID, user.ID, reauthDigest, accountManagementMFAClientID, accountManagementMFAPurpose, definition.Revision, now.UnixMilli(), now.Add(tableMFAEvidenceTTL).UnixMilli(), collectionID, user.ID, definition.Revision, ceremony.digest, attempt}, ExpectedRowsAffected: &one})
	} else {
		statements = append(statements, rhiza.SQLStatement{SQL: "INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) SELECT ?,?,?,?,?,'webauthn' WHERE EXISTS (SELECT 1 FROM login_collection_webauthn_ceremonies WHERE code_digest=? AND consumed_attempt=?)", Args: []any{tokenDigestValue, collectionID, user.ID, now.UnixMilli(), expires.UnixMilli(), ceremony.digest, attempt}, ExpectedRowsAffected: &one})
	}
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "table-wa-login-" + attempt,
		Statements: statements,
	})
	if err != nil || result.RowsAffected < 3+boolInt(reauthDigest != "") {
		return LoginSession{}, ErrConflict
	}
	if reauthDigest != "" {
		return LoginSession{}, nil
	}
	return LoginSession{Token: token, TokenType: "Bearer", ExpiresAt: expires, Method: "webauthn", User: user}, nil
}

func (s *Store) userByIdentifier(ctx context.Context, collectionID, identifier string) (User, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  "SELECT u.id,u.collection_id,u.identifier,'',COALESCE(u.fields_json,'{}'),u.disabled,u.created_at_unix_ms FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.collection_id=? AND u.identifier=? AND u.disabled=0 AND d.enabled=1",
		Args: []any{collectionID, identifier}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return User{}, err
	}
	if len(result.Rows) != 1 {
		return User{}, ErrUnauthorized
	}
	user, _, err := decodeUser(result.Rows[0])
	if err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, collectionID, userID string) ([]WebAuthnCredential, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  "SELECT name,registered_at_unix_ms,last_used_at_unix_ms,user_verified FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=? ORDER BY registered_at_unix_ms,name",
		Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return nil, err
	}
	credentials := make([]WebAuthnCredential, 0, len(result.Rows))
	for _, row := range result.Rows {
		if len(row) != 4 {
			return nil, ErrInvalid
		}
		name, okName := row[0].(string)
		registered, okRegistered := row[1].(int64)
		lastUsed, okLastUsed := row[2].(int64)
		userVerified, okVerified := row[3].(int64)
		if !okName || !okRegistered || !okLastUsed || !okVerified {
			return nil, ErrInvalid
		}
		credentials = append(credentials, WebAuthnCredential{
			Name:         name,
			Registered:   time.UnixMilli(registered).UTC(),
			LastUsed:     time.UnixMilli(lastUsed).UTC(),
			UserVerified: userVerified == 1,
		})
	}
	return credentials, nil
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, collectionID, userID, name, sessionDigest string) error {
	if !validPasskeyName(name) {
		return ErrInvalid
	}
	if !s.hasReauth(ctx, collectionID, userID, sessionDigest) {
		return ErrUnauthorized
	}
	one := int64(1)
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "login-collection-webauthn-delete-" + randomID(),
		Statements: []rhiza.SQLStatement{
			consumeReauth(collectionID, userID, sessionDigest, s.now().UTC()),
			{SQL: `DELETE FROM login_collection_webauthn_credentials WHERE collection_id=? AND user_id=? AND name=?
				AND (
					EXISTS(SELECT 1 FROM login_collection_webauthn_credentials other WHERE other.collection_id=? AND other.user_id=? AND other.name<>?)
					OR EXISTS(
						SELECT 1 FROM login_collection_mfa_evidence e
						JOIN login_collection_mfa_lifecycle l ON l.collection_id=e.collection_id AND l.user_id=e.user_id
						JOIN login_collection_definitions d ON d.id=e.collection_id
						WHERE e.collection_id=? AND e.user_id=? AND e.session_digest=?
							AND e.client_id=? AND e.purpose=? AND e.source='upstream_provider'
							AND e.policy_revision=d.revision AND e.mfa_epoch=l.epoch
							AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>?
							AND (` + storage.UserTableMFASourceGuard() + `)
					)
				)`,
				Args: []any{collectionID, userID, name, collectionID, userID, name, collectionID, userID, sessionDigest, accountManagementMFAClientID, accountManagementMFAPurpose, s.now().UTC().UnixMilli()}, ExpectedRowsAffected: &one},
			{SQL: "UPDATE login_collection_mfa_lifecycle SET epoch=epoch+1,ever_enrolled=1,updated_at_unix_ms=? WHERE collection_id=? AND user_id=? AND EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_definitions d ON d.id=e.collection_id WHERE e.collection_id=? AND e.user_id=? AND e.session_digest=? AND e.client_id=? AND e.purpose=? AND e.policy_revision=d.revision AND e.mfa_epoch=login_collection_mfa_lifecycle.epoch AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>? AND (" + storage.UserTableMFASourceGuard() + "))", Args: []any{s.now().UTC().UnixMilli(), collectionID, userID, collectionID, userID, sessionDigest, accountManagementMFAClientID, accountManagementMFAPurpose, s.now().UTC().UnixMilli()}, ExpectedRowsAffected: &one},
			{SQL: "DELETE FROM login_collection_mfa_evidence WHERE collection_id=? AND user_id=?", Args: []any{collectionID, userID}},
		},
	})
	if err != nil {
		return ErrConflict
	}
	return nil
}

func randomToken(n int) (string, error) {
	value, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
