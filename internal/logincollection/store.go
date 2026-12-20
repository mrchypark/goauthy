// Package logincollection implements collection-local account authentication.
package logincollection

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

var (
	ErrInvalid      = errors.New("invalid user table")
	ErrConflict     = errors.New("user table conflict")
	ErrNotFound     = errors.New("user table not found")
	ErrUnauthorized = errors.New("user table unauthorized")
)

var (
	collectionIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
	fieldNamePattern    = regexp.MustCompile(`^[a-z][a-z0-9_]{1,31}$`)
	usernamePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,63}$`)
	providerIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

var reservedFieldNames = map[string]struct{}{
	"id": {}, "identifier": {}, "password": {}, "password_confirmation": {}, "fields": {}, "csrf_token": {}, "collection": {}, "mode": {},
}

var supportedAuthMethods = map[string]struct{}{
	"password":  {},
	"api_key":   {},
	"passkey":   {},
	"email_otp": {},
	"totp":      {},
}

type Field struct {
	Name      string   `json:"name"`
	Label     string   `json:"label,omitempty"`
	Type      string   `json:"type"`
	Required  bool     `json:"required"`
	MaxLength int      `json:"max_length,omitempty"`
	Options   []string `json:"options,omitempty"`
}

const AdminTableID = "_admin"

type Definition struct {
	OIDCEnabled           bool     `json:"oidc_enabled"`
	ForceMFA              bool     `json:"force_mfa"`
	TrustedMFAProviderIDs []string `json:"trusted_mfa_provider_ids"`
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Identifier            string   `json:"identifier"`
	RegistrationEnabled   bool     `json:"registration_enabled"`
	AuthMethods           []string `json:"auth_methods"`
	ProviderIDs           []string `json:"provider_ids"`
	Fields                []Field  `json:"fields"`
	Enabled               bool     `json:"-"`
	Revision              int64    `json:"revision"`
}

type DefinitionInput struct {
	OIDCEnabled           *bool    `json:"oidc_enabled,omitempty"`
	ForceMFA              bool     `json:"force_mfa"`
	TrustedMFAProviderIDs []string `json:"trusted_mfa_provider_ids"`
	ID                    string   `json:"id"`
	Name                  string   `json:"name"`
	Identifier            string   `json:"identifier"`
	RegistrationEnabled   bool     `json:"registration_enabled"`
	AuthMethods           []string `json:"auth_methods"`
	ProviderIDs           []string `json:"provider_ids"`
	Fields                []Field  `json:"fields"`
	LegacyEnabled         *bool    `json:"enabled,omitempty"`
}

type RegistrationInput struct {
	Identifier           string         `json:"identifier"`
	Password             string         `json:"password"`
	PasswordConfirmation string         `json:"password_confirmation"`
	EmailCode            string         `json:"email_code"`
	Fields               map[string]any `json:"fields"`
}

type User struct {
	ID           string         `json:"id"`
	CollectionID string         `json:"collection_id"`
	Identifier   string         `json:"identifier"`
	Fields       map[string]any `json:"fields"`
	Disabled     bool           `json:"disabled"`
	CreatedAt    time.Time      `json:"created_at"`
	APIKey       string         `json:"api_key,omitempty"`
}

type LoginSession struct {
	Token       string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresAt   time.Time `json:"expires_at"`
	Method      string    `json:"method"`
	MFARequired bool      `json:"mfa_required,omitempty"`
	PendingMFA  bool      `json:"pending_mfa,omitempty"`
	User        User      `json:"user"`
}

type ExternalLink struct {
	ProviderID string    `json:"provider_id"`
	LinkedAt   time.Time `json:"linked_at"`
}

type database interface {
	storage.Executor
	Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error)
}

type Store struct {
	db       database
	now      func() time.Time
	webauthn *tableWebAuthn
	emailOTP emailOTPSender
}

func NewStore(db database) *Store { return &Store{db: db, now: time.Now} }

func validateDefinition(in DefinitionInput, create bool) (DefinitionInput, error) {
	in.ID = strings.TrimSpace(in.ID)
	in.Name = strings.TrimSpace(in.Name)
	if in.LegacyEnabled != nil && !*in.LegacyEnabled {
		return DefinitionInput{}, ErrInvalid
	}
	if create && (!collectionIDPattern.MatchString(in.ID) || in.ID == AdminTableID) {
		return DefinitionInput{}, ErrInvalid
	}
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 128 {
		return DefinitionInput{}, ErrInvalid
	}
	if in.Identifier != "email" && in.Identifier != "username" {
		return DefinitionInput{}, ErrInvalid
	}
	if len(in.AuthMethods) > len(supportedAuthMethods) {
		return DefinitionInput{}, ErrInvalid
	}
	methodSeen := make(map[string]bool, len(in.AuthMethods))
	for _, method := range in.AuthMethods {
		if _, ok := supportedAuthMethods[method]; !ok || methodSeen[method] {
			return DefinitionInput{}, ErrInvalid
		}
		methodSeen[method] = true
	}
	if len(in.ProviderIDs) > 16 {
		return DefinitionInput{}, ErrInvalid
	}
	if in.ProviderIDs == nil {
		in.ProviderIDs = []string{}
	}
	providerSeen := make(map[string]bool, len(in.ProviderIDs))
	for i := range in.ProviderIDs {
		providerID := strings.TrimSpace(in.ProviderIDs[i])
		if !providerIDPattern.MatchString(providerID) || providerSeen[providerID] {
			return DefinitionInput{}, ErrInvalid
		}
		in.ProviderIDs[i] = providerID
		providerSeen[providerID] = true
	}
	if len(in.TrustedMFAProviderIDs) > 16 {
		return DefinitionInput{}, ErrInvalid
	}
	if in.TrustedMFAProviderIDs == nil {
		in.TrustedMFAProviderIDs = []string{}
	}
	trustedSeen := make(map[string]bool, len(in.TrustedMFAProviderIDs))
	for i := range in.TrustedMFAProviderIDs {
		providerID := strings.TrimSpace(in.TrustedMFAProviderIDs[i])
		if !providerIDPattern.MatchString(providerID) || !providerSeen[providerID] || trustedSeen[providerID] {
			return DefinitionInput{}, ErrInvalid
		}
		in.TrustedMFAProviderIDs[i] = providerID
		trustedSeen[providerID] = true
	}
	if len(in.AuthMethods) == 0 && len(in.ProviderIDs) == 0 {
		return DefinitionInput{}, ErrInvalid
	}
	if in.ForceMFA && !definitionMFAPathAvailable(in) {
		return DefinitionInput{}, ErrInvalid
	}
	if len(in.Fields) > 32 {
		return DefinitionInput{}, ErrInvalid
	}
	seen := make(map[string]bool, len(in.Fields))
	for i := range in.Fields {
		field := &in.Fields[i]
		field.Name = strings.TrimSpace(field.Name)
		field.Label = strings.TrimSpace(field.Label)
		if !fieldNamePattern.MatchString(field.Name) || seen[field.Name] {
			return DefinitionInput{}, ErrInvalid
		}
		if _, reserved := reservedFieldNames[field.Name]; reserved || utf8.RuneCountInString(field.Label) > 64 {
			return DefinitionInput{}, ErrInvalid
		}
		seen[field.Name] = true
		switch field.Type {
		case "string", "email", "url", "number", "boolean", "date":
			if len(field.Options) != 0 {
				return DefinitionInput{}, ErrInvalid
			}
		case "select":
			if len(field.Options) < 1 || len(field.Options) > 64 {
				return DefinitionInput{}, ErrInvalid
			}
			unique := make(map[string]bool, len(field.Options))
			for _, option := range field.Options {
				if option == "" || utf8.RuneCountInString(option) > 64 || unique[option] {
					return DefinitionInput{}, ErrInvalid
				}
				unique[option] = true
			}
		default:
			return DefinitionInput{}, ErrInvalid
		}
		if field.Type == "string" || field.Type == "email" || field.Type == "url" {
			if field.MaxLength == 0 {
				field.MaxLength = 254
			}
			if field.MaxLength < 1 || field.MaxLength > 1024 {
				return DefinitionInput{}, ErrInvalid
			}
		} else if field.MaxLength != 0 {
			return DefinitionInput{}, ErrInvalid
		}
	}
	return in, nil
}

func definitionMFAPathAvailable(in DefinitionInput) bool {
	return slices.Contains(in.AuthMethods, "passkey") || slices.Contains(in.AuthMethods, "totp") || len(in.TrustedMFAProviderIDs) > 0
}

func (s *Store) CreateDefinition(ctx context.Context, in DefinitionInput, guard func() (string, []any)) (Definition, error) {
	in, err := validateDefinition(in, true)
	if err != nil {
		return Definition{}, err
	}
	if err := s.validateAuthMethodCapabilities(in); err != nil {
		return Definition{}, err
	}
	fields, _ := json.Marshal(in.Fields)
	methods, _ := json.Marshal(in.AuthMethods)
	providerIDs, _ := json.Marshal(in.ProviderIDs)
	trustedMFAProviderIDs, _ := json.Marshal(in.TrustedMFAProviderIDs)
	g, args := collectionGuard(guard)
	now := s.now().UTC().UnixMilli()
	oidcEnabled := in.OIDCEnabled != nil && *in.OIDCEnabled
	requestArgs := []any{in.ID, in.Name, in.Identifier, boolInt(in.RegistrationEnabled), string(methods), string(providerIDs), string(trustedMFAProviderIDs), string(fields), boolInt(oidcEnabled), boolInt(in.ForceMFA), now, now}
	requestArgs = append(requestArgs, args...)
	requestArgs = append(requestArgs, in.ID)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "login-collection-definition-create-" + randomID(),
		SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,trusted_mfa_provider_ids_json,fields_json,oidc_enabled,force_mfa,revision,created_at_unix_ms,updated_at_unix_ms)
			SELECT ?,?,?,?,?,?,?,?,?,?,1,?,? WHERE (` + g + `) AND NOT EXISTS(SELECT 1 FROM login_collection_definitions d WHERE d.id=?)`,
		Args: requestArgs,
	})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return Definition{}, ErrConflict
		}
		return Definition{}, err
	}
	if result.RowsAffected != 1 {
		if _, lookupErr := s.GetDefinition(ctx, in.ID, guard); lookupErr == nil {
			return Definition{}, ErrConflict
		}
		return Definition{}, ErrUnauthorized
	}
	return Definition{ID: in.ID, Name: in.Name, Identifier: in.Identifier, RegistrationEnabled: in.RegistrationEnabled, AuthMethods: in.AuthMethods, ProviderIDs: in.ProviderIDs, TrustedMFAProviderIDs: in.TrustedMFAProviderIDs, Fields: in.Fields, Enabled: true, OIDCEnabled: oidcEnabled, ForceMFA: in.ForceMFA, Revision: 1}, nil
}

func (s *Store) UpdateDefinition(ctx context.Context, id string, revision int64, in DefinitionInput, guard func() (string, []any)) (Definition, error) {
	if revision < 1 || id == AdminTableID {
		return Definition{}, ErrInvalid
	}
	in, err := validateDefinition(in, false)
	if err != nil {
		return Definition{}, err
	}
	if err := s.validateAuthMethodCapabilities(in); err != nil {
		return Definition{}, err
	}
	old, err := s.GetDefinition(ctx, id, guard)
	if err != nil {
		return Definition{}, err
	}
	if !definitionMFAPathAvailable(in) {
		bound, queryErr := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT EXISTS(SELECT 1 FROM managed_oauth_clients c WHERE c.deleted=0 AND c.enabled=1 AND c.force_mfa=1 AND json_extract(c.metadata_json,'$.user_table_id')=?)`, Args: []any{id}, Consistency: rhiza.ConsistencyLinearizable})
		if queryErr != nil || len(bound.Rows) != 1 || len(bound.Rows[0]) != 1 {
			return Definition{}, ErrInvalid
		}
		clientRequiresMFA, ok := bound.Rows[0][0].(int64)
		if !ok || clientRequiresMFA == 1 {
			return Definition{}, ErrInvalid
		}
	}
	for _, providerID := range old.ProviderIDs {
		if slices.Contains(in.ProviderIDs, providerID) {
			continue
		}
		linked, err := s.hasExternalLink(ctx, id, providerID)
		if err != nil {
			return Definition{}, err
		}
		if linked {
			return Definition{}, ErrConflict
		}
	}
	fields, _ := json.Marshal(in.Fields)
	methods, _ := json.Marshal(in.AuthMethods)
	providerIDs, _ := json.Marshal(in.ProviderIDs)
	trustedMFAProviderIDs, _ := json.Marshal(in.TrustedMFAProviderIDs)
	g, args := collectionGuard(guard)
	now := s.now().UTC().UnixMilli()
	enabled := old.Enabled
	if in.LegacyEnabled != nil && *in.LegacyEnabled {
		enabled = true
	}
	oidcEnabled := old.OIDCEnabled
	if in.OIDCEnabled != nil {
		oidcEnabled = *in.OIDCEnabled
	}
	params := []any{in.Name, in.Identifier, boolInt(in.RegistrationEnabled), string(methods), string(providerIDs), string(trustedMFAProviderIDs), string(fields), boolInt(enabled), boolInt(oidcEnabled), boolInt(in.ForceMFA), now, id, revision}
	params = append(params, args...)
	schemaChanged := old.Identifier != in.Identifier || !reflect.DeepEqual(old.Fields, in.Fields)
	noUsers := ""
	if schemaChanged {
		noUsers = " AND NOT EXISTS(SELECT 1 FROM login_collection_users u WHERE u.collection_id=?)"
		params = append(params, id)
	}
	if !oidcEnabled {
		noUsers += " AND " + noOIDCClientBindings
		params = append(params, id)
	}
	if !definitionMFAPathAvailable(in) {
		noUsers += " AND NOT EXISTS(SELECT 1 FROM managed_oauth_clients c WHERE c.deleted=0 AND c.enabled=1 AND c.force_mfa=1 AND json_extract(c.metadata_json,'$.user_table_id')=?)"
		params = append(params, id)
	}
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "login-collection-definition-update-" + randomID(),
		SQL:       `UPDATE login_collection_definitions SET name=?,identifier=?,registration_enabled=?,auth_methods_json=?,provider_ids_json=?,trusted_mfa_provider_ids_json=?,fields_json=?,enabled=?,oidc_enabled=?,force_mfa=?,revision=revision+1,updated_at_unix_ms=? WHERE id=? AND revision=? AND (` + g + `)` + noUsers,
		Args:      params,
	})
	if err != nil {
		return Definition{}, err
	}
	if result.RowsAffected != 1 {
		return Definition{}, ErrConflict
	}
	return Definition{ID: id, Name: in.Name, Identifier: in.Identifier, RegistrationEnabled: in.RegistrationEnabled, AuthMethods: in.AuthMethods, ProviderIDs: in.ProviderIDs, TrustedMFAProviderIDs: in.TrustedMFAProviderIDs, Fields: in.Fields, Enabled: enabled, OIDCEnabled: oidcEnabled, ForceMFA: in.ForceMFA, Revision: revision + 1}, nil
}

func (s *Store) GetDefinition(ctx context.Context, id string, guard func() (string, []any)) (Definition, error) {
	g, args := collectionGuard(guard)
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,trusted_mfa_provider_ids_json,fields_json,enabled,revision,oidc_enabled,force_mfa FROM login_collection_definitions WHERE id=? AND (` + g + `)`,
		Args: append([]any{id}, args...), Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return Definition{}, err
	}
	if len(result.Rows) != 1 {
		return Definition{}, ErrNotFound
	}
	return decodeDefinition(result.Rows[0])
}

func (s *Store) ListDefinitions(ctx context.Context, guard func() (string, []any)) ([]Definition, error) {
	g, args := collectionGuard(guard)
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,trusted_mfa_provider_ids_json,fields_json,enabled,revision,oidc_enabled,force_mfa FROM login_collection_definitions WHERE (` + g + `) ORDER BY id`,
		Args: args, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return nil, err
	}
	out := make([]Definition, 0, len(result.Rows))
	for _, row := range result.Rows {
		item, err := decodeDefinition(row)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Store) ListUsers(ctx context.Context, collectionID string, guard func() (string, []any)) ([]User, error) {
	if _, err := s.GetDefinition(ctx, collectionID, guard); err != nil {
		return nil, err
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT id,collection_id,identifier,'',COALESCE(fields_json,'{}'),disabled,created_at_unix_ms FROM login_collection_users WHERE collection_id=? ORDER BY identifier LIMIT 200`,
		Args: []any{collectionID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return nil, err
	}
	out := make([]User, 0, len(result.Rows))
	for _, row := range result.Rows {
		user, _, err := decodeUser(row)
		if err != nil {
			return nil, err
		}
		out = append(out, user)
	}
	return out, nil
}

func (s *Store) UserByID(ctx context.Context, collectionID, userID string) (User, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT u.id,u.collection_id,u.identifier,'',COALESCE(u.fields_json,'{}'),u.disabled,u.created_at_unix_ms FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.collection_id=? AND u.id=? AND d.enabled=1`,
		Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable,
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

func (s *Store) ListExternalLinks(ctx context.Context, collectionID, userID string) ([]ExternalLink, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT provider_id,linked_at_unix_ms FROM login_collection_external_links WHERE collection_id=? AND user_id=? ORDER BY provider_id`,
		Args: []any{collectionID, userID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return nil, err
	}
	links := make([]ExternalLink, 0, len(result.Rows))
	for _, row := range result.Rows {
		if len(row) != 2 {
			return nil, ErrInvalid
		}
		providerID, okProvider := row[0].(string)
		linkedAt, okTime := row[1].(int64)
		if !okProvider || !okTime {
			return nil, ErrInvalid
		}
		links = append(links, ExternalLink{ProviderID: providerID, LinkedAt: time.UnixMilli(linkedAt).UTC()})
	}
	return links, nil
}

func (s *Store) FindExternalUser(ctx context.Context, collectionID, providerID, externalKey string) (User, bool, error) {
	if externalKey == "" {
		return User{}, false, ErrInvalid
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT u.id,u.collection_id,u.identifier,'',COALESCE(u.fields_json,'{}'),u.disabled,u.created_at_unix_ms
			FROM login_collection_external_links l
			JOIN login_collection_users u ON u.id=l.user_id AND u.collection_id=l.collection_id
			JOIN login_collection_definitions d ON d.id=u.collection_id AND d.enabled=1
			WHERE l.collection_id=? AND l.provider_id=? AND l.external_key=?
			AND EXISTS(SELECT 1 FROM json_each(d.provider_ids_json) j WHERE j.value=l.provider_id)`,
		Args: []any{collectionID, providerID, externalKey}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return User{}, false, err
	}
	if len(result.Rows) == 0 {
		return User{}, false, nil
	}
	if len(result.Rows) != 1 {
		return User{}, false, ErrInvalid
	}
	user, _, err := decodeUser(result.Rows[0])
	if err != nil || user.Disabled {
		return User{}, false, ErrUnauthorized
	}
	return user, true, nil
}

func (s *Store) LinkExternal(ctx context.Context, collectionID, userID, sessionDigest, providerID, externalKey string) error {
	if externalKey == "" || userID == "" || len(sessionDigest) != 43 {
		return ErrInvalid
	}
	now := s.now().UTC().UnixMilli()
	one := int64(1)
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-external-link-" + randomID(), Statements: []rhiza.SQLStatement{
		consumeReauth(collectionID, userID, sessionDigest, time.UnixMilli(now).UTC()),
		{SQL: `INSERT INTO login_collection_external_links(collection_id,provider_id,external_key,user_id,linked_at_unix_ms)
		SELECT ?,?,?,?,? WHERE EXISTS(
			SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id
			JOIN login_collection_sessions s ON s.collection_id=u.collection_id AND s.user_id=u.id
			WHERE u.id=? AND u.collection_id=? AND s.token_digest=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1
			AND EXISTS(SELECT 1 FROM json_each(d.provider_ids_json) j WHERE j.value=?) AND ` + freshAccountManagementMFAGuard() + `)
		AND NOT EXISTS(SELECT 1 FROM login_collection_external_links l WHERE l.collection_id=? AND l.user_id=? AND l.provider_id=?)`,
			Args: []any{collectionID, providerID, externalKey, userID, now, userID, collectionID, sessionDigest, now, providerID, now, collectionID, userID, providerID}, ExpectedRowsAffected: &one},
	}})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrConflict
		}
		return ErrUnauthorized
	}
	return nil
}

func (s *Store) RegisterExternal(ctx context.Context, collectionID, providerID, externalKey string, in RegistrationInput) (User, error) {
	d, err := s.PublicDefinition(ctx, collectionID)
	if err != nil || !d.RegistrationEnabled || !slices.Contains(d.ProviderIDs, providerID) {
		return User{}, ErrNotFound
	}
	if externalKey == "" {
		return User{}, ErrInvalid
	}
	identifier, err := normalizeIdentifier(d.Identifier, in.Identifier)
	if err != nil {
		return User{}, err
	}
	emailVerified := boolInt(d.Identifier == "email")
	values, err := validateFieldValues(d.Fields, in.Fields)
	if err != nil {
		return User{}, err
	}
	rawFields, _ := json.Marshal(values)
	id := newRecordID()
	now := s.now().UTC().UnixMilli()
	one := int64(1)
	snapshot, snapshotArgs := definitionSnapshotGuard(d)
	createArgs := []any{id, collectionID, identifier, "!provider-only", string(rawFields), emailVerified, now, now, collectionID}
	createArgs = append(createArgs, snapshotArgs...)
	createArgs = append(createArgs, collectionID, identifier)
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-external-user-create-" + id, Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_users(id,collection_id,identifier,password_phc,api_key_digest,fields_json,email_verified,disabled,created_at_unix_ms,updated_at_unix_ms)
			SELECT ?,?,?,?,NULL,?,?,0,?,? WHERE EXISTS(SELECT 1 FROM login_collection_definitions d WHERE d.id=? AND d.enabled=1 AND d.registration_enabled=1 AND ` + snapshot + `)
			AND NOT EXISTS(SELECT 1 FROM login_collection_users u WHERE u.collection_id=? AND u.identifier=?)`,
			Args: createArgs, ExpectedRowsAffected: &one},
		{SQL: `INSERT INTO login_collection_external_links(collection_id,provider_id,external_key,user_id,linked_at_unix_ms)
			SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM login_collection_definitions d WHERE d.id=? AND d.enabled=1 AND d.registration_enabled=1
			AND EXISTS(SELECT 1 FROM json_each(d.provider_ids_json) j WHERE j.value=?))
			AND EXISTS(SELECT 1 FROM login_collection_users u WHERE u.id=? AND u.collection_id=?)`,
			Args: []any{collectionID, providerID, externalKey, id, now, collectionID, providerID, id, collectionID}, ExpectedRowsAffected: &one},
	}})
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return User{}, ErrConflict
		}
		return User{}, err
	}
	return User{ID: id, CollectionID: collectionID, Identifier: identifier, Fields: values, CreatedAt: time.UnixMilli(now).UTC()}, nil
}

const noOIDCClientBindings = `NOT EXISTS(SELECT 1 FROM managed_oauth_clients c WHERE c.deleted=0 AND json_extract(c.metadata_json,'$.user_table_id')=?)`

func (s *Store) DeleteDefinition(ctx context.Context, id string, revision int64, guard func() (string, []any)) error {
	if id == AdminTableID {
		return ErrInvalid
	}
	g, args := collectionGuard(guard)
	one := int64(1)
	statements := []rhiza.SQLStatement{{
		SQL:  `DELETE FROM login_collection_definitions WHERE id=? AND revision=? AND (` + g + `) AND NOT EXISTS(SELECT 1 FROM login_collection_users u WHERE u.collection_id=?) AND ` + noOIDCClientBindings,
		Args: append([]any{id, revision}, append(args, id, id)...), ExpectedRowsAffected: &one,
	}}
	statements = append(statements, storage.UserTableRBACDefinitionDeleteStatements(id)...)
	delegatedRole := "goauthy_admin:user_table:" + id
	statements = append(statements,
		rhiza.SQLStatement{SQL: "DELETE FROM login_collection_mfa_evidence WHERE collection_id=?", Args: []any{id}},
		rhiza.SQLStatement{SQL: "DELETE FROM login_collection_webauthn_mfa_ceremonies WHERE collection_id=?", Args: []any{id}},
		rhiza.SQLStatement{SQL: "DELETE FROM login_collection_mfa_lifecycle WHERE collection_id=?", Args: []any{id}},
		rhiza.SQLStatement{SQL: "DELETE FROM login_collection_totp_credentials WHERE collection_id=?", Args: []any{id}},
		rhiza.SQLStatement{SQL: "DELETE FROM rbac_user_roles WHERE role_id IN (SELECT id FROM rbac_roles WHERE name=?)", Args: []any{delegatedRole}},
		rhiza.SQLStatement{SQL: "DELETE FROM rbac_roles WHERE name=?", Args: []any{delegatedRole}},
	)
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-definition-delete-" + randomID(), Statements: statements})
	if err != nil {
		return ErrConflict
	}

	return nil
}

func (s *Store) PublicDefinition(ctx context.Context, id string) (Definition, error) {
	if id == AdminTableID {
		return Definition{}, ErrNotFound
	}
	d, err := s.GetDefinition(ctx, id, nil)
	if err != nil || !d.Enabled {
		return Definition{}, ErrNotFound
	}
	return d, nil
}

func (s *Store) Register(ctx context.Context, collectionID string, in RegistrationInput) (User, error) {
	d, err := s.PublicDefinition(ctx, collectionID)
	if err != nil || !d.RegistrationEnabled {
		return User{}, ErrNotFound
	}
	if !slices.Contains(d.AuthMethods, "password") && !slices.Contains(d.AuthMethods, "api_key") &&
		!(s.EmailOTPEnabled() && slices.Contains(d.AuthMethods, "email_otp")) {
		return User{}, ErrUnauthorized
	}
	identifier, err := normalizeIdentifier(d.Identifier, in.Identifier)
	if err != nil {
		return User{}, err
	}
	needsEmailVerification := d.Identifier == "email" && slices.Contains(d.AuthMethods, "email_otp")
	values, err := validateFieldValues(d.Fields, in.Fields)
	if err != nil {
		return User{}, err
	}
	phc := "!api-key-only"
	if slices.Contains(d.AuthMethods, "password") {
		if in.Password != in.PasswordConfirmation {
			return User{}, ErrInvalid
		}
		if err := credential.ValidatePasswordStrength(in.Password, credential.DefaultPasswordPolicy()); err != nil {
			return User{}, ErrInvalid
		}
		phc, err = credential.Hash([]byte(in.Password))
		if err != nil {
			return User{}, err
		}
	}
	if needsEmailVerification {
		if !s.EmailOTPEnabled() {
			return User{}, ErrUnauthorized
		}
		if strings.TrimSpace(in.EmailCode) == "" {
			return User{}, ErrInvalid
		}
		ok, err := s.emailOTP.VerifyOTPCode(ctx, signupEmailOTPSubject(collectionID, identifier), strings.TrimSpace(in.EmailCode))
		if err != nil || !ok {
			return User{}, ErrUnauthorized
		}
	}
	rawFields, _ := json.Marshal(values)
	var apiKey, apiKeyDigest any
	if slices.Contains(d.AuthMethods, "api_key") {
		rawKey, digest, keyErr := newToken()
		if keyErr != nil {
			return User{}, keyErr
		}
		apiKey, apiKeyDigest = rawKey, digest
	}
	id := newRecordID()
	now := s.now().UTC().UnixMilli()
	snapshot, snapshotArgs := definitionSnapshotGuard(d)
	createArgs := []any{id, collectionID, identifier, phc, apiKeyDigest, string(rawFields), boolInt(needsEmailVerification), now, now, collectionID}
	createArgs = append(createArgs, snapshotArgs...)
	createArgs = append(createArgs, boolInt(needsEmailVerification), collectionID, identifier)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID: "login-collection-user-create-" + id,
		SQL: `INSERT INTO login_collection_users(id,collection_id,identifier,password_phc,api_key_digest,fields_json,email_verified,disabled,created_at_unix_ms,updated_at_unix_ms)
			SELECT ?,?,?,?,?,?,?,0,?,? WHERE EXISTS(SELECT 1 FROM login_collection_definitions d WHERE d.id=? AND d.enabled=1 AND d.registration_enabled=1 AND ` + snapshot + ` AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='email_otp')=?)
			AND NOT EXISTS(SELECT 1 FROM login_collection_users u WHERE u.collection_id=? AND u.identifier=?)`,
		Args: createArgs,
	})
	if err != nil {
		return User{}, err
	}
	if result.RowsAffected != 1 {
		d, definitionErr := s.PublicDefinition(ctx, collectionID)
		if definitionErr != nil || !d.RegistrationEnabled {
			return User{}, ErrNotFound
		}
		return User{}, ErrConflict
	}
	created := User{ID: id, CollectionID: collectionID, Identifier: identifier, Fields: values, CreatedAt: time.UnixMilli(now).UTC()}
	if apiKey != nil {
		created.APIKey = apiKey.(string)
	}
	return created, nil
}

func (s *Store) Authenticate(ctx context.Context, collectionID, identifier, password string) (LoginSession, error) {
	user, verifiedPHC, err := s.verifyPasswordForLogin(ctx, collectionID, identifier, password)
	if err != nil {
		return LoginSession{}, err
	}
	return s.newPasswordSession(ctx, collectionID, user, verifiedPHC)
}

func (s *Store) verifyPassword(ctx context.Context, collectionID, identifier, password string) (User, error) {
	user, _, err := s.verifyPasswordForLogin(ctx, collectionID, identifier, password)
	return user, err
}

func (s *Store) verifyPasswordForLogin(ctx context.Context, collectionID, identifier, password string) (User, string, error) {
	d, err := s.PublicDefinition(ctx, collectionID)
	if err != nil {
		return User{}, "", ErrUnauthorized
	}
	if !slices.Contains(d.AuthMethods, "password") {
		return User{}, "", ErrUnauthorized
	}
	identifier, err = normalizeIdentifier(d.Identifier, identifier)
	if err != nil {
		return User{}, "", ErrUnauthorized
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT u.id,u.collection_id,u.identifier,u.password_phc,COALESCE(u.fields_json,'{}'),u.disabled,u.created_at_unix_ms FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.collection_id=? AND u.identifier=? AND d.enabled=1`,
		Args: []any{collectionID, identifier}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return User{}, "", err
	}
	var user User
	var phc string
	if len(result.Rows) == 1 {
		user, phc, err = decodeUser(result.Rows[0])
		if err != nil {
			return User{}, "", err
		}
	}
	valid, upgrade, err := credential.VerifyOrDummyContext(ctx, []byte(password), phc)
	if err != nil {
		return User{}, "", err
	}
	if len(result.Rows) != 1 || user.Disabled || !valid {
		return User{}, "", ErrUnauthorized
	}
	if upgrade {
		if updated, hashErr := credential.Hash([]byte(password)); hashErr == nil {
			upgradeResult, upgradeErr := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-password-upgrade-" + user.ID + "-" + randomID(), SQL: `UPDATE login_collection_users SET password_phc=?,updated_at_unix_ms=? WHERE id=? AND collection_id=? AND password_phc=?`, Args: []any{updated, s.now().UTC().UnixMilli(), user.ID, collectionID, phc}})
			if upgradeErr == nil && upgradeResult.RowsAffected == 1 {
				phc = updated
			}
		}
	}
	return user, phc, nil
}

func (s *Store) AuthenticateAPIKey(ctx context.Context, collectionID, identifier, apiKey string) (LoginSession, error) {
	user, verifiedDigest, err := s.verifyAPIKey(ctx, collectionID, identifier, apiKey)
	if err != nil {
		return LoginSession{}, err
	}
	return s.newAPIKeySession(ctx, collectionID, user, verifiedDigest)
}

func (s *Store) verifyAPIKey(ctx context.Context, collectionID, identifier, apiKey string) (User, string, error) {
	d, err := s.PublicDefinition(ctx, collectionID)
	if err != nil || !slices.Contains(d.AuthMethods, "api_key") {
		return User{}, "", ErrUnauthorized
	}
	identifier, err = normalizeIdentifier(d.Identifier, identifier)
	if err != nil || apiKey == "" {
		return User{}, "", ErrUnauthorized
	}
	digest, err := tokenDigest(apiKey)
	if err != nil {
		return User{}, "", ErrUnauthorized
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT u.id,u.collection_id,u.identifier,u.api_key_digest,COALESCE(u.fields_json,'{}'),u.disabled,u.created_at_unix_ms FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.collection_id=? AND u.identifier=? AND d.enabled=1`,
		Args: []any{collectionID, identifier}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return User{}, "", err
	}
	if len(result.Rows) != 1 {
		return User{}, "", ErrUnauthorized
	}
	user, storedDigest, err := decodeAPIKeyUser(result.Rows[0])
	if err != nil || user.Disabled || storedDigest == "" || subtle.ConstantTimeCompare([]byte(storedDigest), []byte(digest)) != 1 {
		return User{}, "", ErrUnauthorized
	}
	return user, digest, nil
}

func (s *Store) newSession(ctx context.Context, collectionID string, user User, method string) (LoginSession, error) {
	return s.newSessionForUser(ctx, collectionID, user, method, "", "")
}

func (s *Store) newPasswordSession(ctx context.Context, collectionID string, user User, verifiedPHC string) (LoginSession, error) {
	return s.newSessionForUser(ctx, collectionID, user, "password", verifiedPHC, "")
}

func (s *Store) newAPIKeySession(ctx context.Context, collectionID string, user User, verifiedDigest string) (LoginSession, error) {
	return s.newSessionForUser(ctx, collectionID, user, "api_key", "", verifiedDigest)
}

func (s *Store) newSessionForUser(ctx context.Context, collectionID string, user User, method, verifiedPHC, verifiedAPIKeyDigest string) (LoginSession, error) {
	token, digest, err := newToken()
	if err != nil {
		return LoginSession{}, err
	}
	now := s.now().UTC()
	expires := now.Add(24 * time.Hour)
	one := int64(1)
	result, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "login-collection-session-create-" + randomID(), Statements: []rhiza.SQLStatement{
		{SQL: `DELETE FROM login_collection_sessions WHERE expires_at_unix_ms<=? OR (revoked_at_unix_ms IS NOT NULL AND revoked_at_unix_ms<=?)`, Args: []any{now.UnixMilli(), now.Add(-24 * time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method)
			SELECT ?,?,?,?,?,? WHERE EXISTS(
				SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id
				WHERE u.id=? AND u.collection_id=? AND u.disabled=0 AND d.enabled=1
				AND (?='' OR (u.password_phc=? AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='password')))
				AND (?='' OR (u.api_key_digest=? AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='api_key')))
			)`, Args: []any{digest, collectionID, user.ID, now.UnixMilli(), expires.UnixMilli(), method, user.ID, collectionID, verifiedPHC, verifiedPHC, verifiedAPIKeyDigest, verifiedAPIKeyDigest}, ExpectedRowsAffected: &one},
	}})
	if result.ErrorCode == rhiza.MutationErrorCodePreconditionFailed {
		return LoginSession{}, ErrUnauthorized
	}
	if err != nil {
		return LoginSession{}, err
	}
	d, definitionErr := s.PublicDefinition(ctx, collectionID)
	if definitionErr != nil {
		return LoginSession{}, definitionErr
	}
	return LoginSession{Token: token, TokenType: "Bearer", ExpiresAt: expires, Method: method, MFARequired: d.ForceMFA, PendingMFA: d.ForceMFA, User: user}, nil
}

func (s *Store) UserForToken(ctx context.Context, collectionID, token string) (User, error) {
	user, _, err := s.userForToken(ctx, collectionID, token, false)
	return user, err
}

// PendingDirectSessionUser is limited to setup, reauthentication, and MFA
// step-up handlers. It must never be used for profile or bearer APIs.
func (s *Store) PendingDirectSessionUser(ctx context.Context, collectionID, token string) (User, string, error) {
	return s.userForToken(ctx, collectionID, token, true)
}

func (s *Store) userForToken(ctx context.Context, collectionID, token string, allowPending bool) (User, string, error) {
	digest, err := tokenDigest(token)
	if err != nil {
		return User{}, "", ErrUnauthorized
	}
	now := s.now().UTC().UnixMilli()
	mfaGate := ""
	if !allowPending {
		mfaGate = ` AND (d.force_mfa=0 OR (d.revision=s.mfa_policy_revision AND EXISTS(SELECT 1 FROM login_collection_mfa_evidence e JOIN login_collection_mfa_lifecycle l ON l.collection_id=e.collection_id AND l.user_id=e.user_id AND l.epoch=e.mfa_epoch WHERE e.proof_digest=s.mfa_proof_digest AND e.collection_id=s.collection_id AND e.user_id=s.user_id AND e.session_digest=s.token_digest AND e.client_id='direct_session' AND e.purpose='direct_session' AND e.mfa_epoch=s.mfa_epoch AND e.source=s.mfa_source AND e.policy_revision=s.mfa_policy_revision AND e.verified_at_unix_ms=s.mfa_authenticated_at_unix_ms AND e.consumed_attempt IS NULL AND e.expires_at_unix_ms>s.mfa_authenticated_at_unix_ms AND (` + storage.UserTableMFASourceGuard() + `))))`
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT u.id,u.collection_id,u.identifier,'',COALESCE(u.fields_json,'{}'),u.disabled,u.created_at_unix_ms FROM login_collection_sessions s JOIN login_collection_users u ON u.id=s.user_id AND u.collection_id=s.collection_id JOIN login_collection_definitions d ON d.id=s.collection_id WHERE s.token_digest=? AND s.collection_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>? AND d.enabled=1` + mfaGate,
		Args: []any{digest, collectionID, now}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return User{}, "", err
	}
	if len(result.Rows) != 1 {
		return User{}, "", ErrUnauthorized
	}
	user, _, err := decodeUser(result.Rows[0])
	if err != nil || user.Disabled {
		return User{}, "", ErrUnauthorized
	}
	return user, digest, nil
}

func (s *Store) RevokeToken(ctx context.Context, collectionID, token string) error {
	digest, err := tokenDigest(token)
	if err != nil {
		return ErrUnauthorized
	}
	user, _, err := s.PendingDirectSessionUser(ctx, collectionID, token)
	if err != nil {
		return err
	}
	if err := s.RevokeUserSession(ctx, collectionID, user.ID, digest, selfSessionGuard(collectionID, user.ID, digest, s.now)); err != nil {
		if err != ErrNotFound {
			return err
		}
		return ErrUnauthorized
	}
	return nil
}

func normalizeIdentifier(kind, value string) (string, error) {
	value = strings.TrimSpace(value)
	if kind == "email" {
		if len(value) > 254 {
			return "", ErrInvalid
		}
		parsed, err := mail.ParseAddress(value)
		if err != nil || !strings.EqualFold(parsed.Address, value) || parsed.Name != "" {
			return "", ErrInvalid
		}
		return strings.ToLower(value), nil
	}
	value = strings.ToLower(value)
	if !usernamePattern.MatchString(value) {
		return "", ErrInvalid
	}
	return value, nil
}

func validateFieldValues(defs []Field, input map[string]any) (map[string]any, error) {
	if input == nil {
		input = map[string]any{}
	}
	known := make(map[string]Field, len(defs))
	for _, field := range defs {
		known[field.Name] = field
	}
	for key := range input {
		if _, ok := known[key]; !ok {
			return nil, ErrInvalid
		}
	}
	values := make(map[string]any, len(input))
	for _, field := range defs {
		value, present := input[field.Name]
		if !present || value == nil {
			if field.Required {
				return nil, ErrInvalid
			}
			continue
		}
		validated, err := validateFieldValue(field, value)
		if err != nil {
			return nil, err
		}
		values[field.Name] = validated
	}
	return values, nil
}

func validateFieldValue(field Field, value any) (any, error) {
	switch field.Type {
	case "string", "email", "url", "date", "select":
		s, ok := value.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, ErrInvalid
		}
		if field.MaxLength > 0 && utf8.RuneCountInString(s) > field.MaxLength {
			return nil, ErrInvalid
		}
		switch field.Type {
		case "email":
			parsed, err := mail.ParseAddress(s)
			if err != nil || parsed.Address != s {
				return nil, ErrInvalid
			}
		case "url":
			u, err := url.Parse(s)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, ErrInvalid
			}
		case "date":
			if _, err := time.Parse("2006-01-02", s); err != nil {
				return nil, ErrInvalid
			}
		case "select":
			if !slices.Contains(field.Options, s) {
				return nil, ErrInvalid
			}
		}
		return s, nil
	case "number":
		if _, ok := value.(float64); !ok {
			return nil, ErrInvalid
		}
		return value, nil
	case "boolean":
		if _, ok := value.(bool); !ok {
			return nil, ErrInvalid
		}
		return value, nil
	default:
		return nil, ErrInvalid
	}
}

func decodeDefinition(row []any) (Definition, error) {
	if len(row) != 12 {
		return Definition{}, ErrInvalid
	}
	id, ok1 := row[0].(string)
	name, ok2 := row[1].(string)
	identifier, ok3 := row[2].(string)
	registration, ok4 := row[3].(int64)
	methodsRaw, ok5 := row[4].(string)
	providerIDsRaw, ok6 := row[5].(string)
	trustedMFAProviderIDsRaw, ok7 := row[6].(string)
	fieldsRaw, ok8 := row[7].(string)
	enabled, ok9 := row[8].(int64)
	revision, ok10 := row[9].(int64)
	oidcEnabled, ok11 := row[10].(int64)
	forceMFA, ok12 := row[11].(int64)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9 && ok10 && ok11 && ok12) || (forceMFA != 0 && forceMFA != 1) {
		return Definition{}, ErrInvalid
	}
	var methods []string
	var providerIDs []string
	var trustedMFAProviderIDs []string
	var fields []Field
	if json.Unmarshal([]byte(methodsRaw), &methods) != nil || json.Unmarshal([]byte(providerIDsRaw), &providerIDs) != nil || json.Unmarshal([]byte(trustedMFAProviderIDsRaw), &trustedMFAProviderIDs) != nil || json.Unmarshal([]byte(fieldsRaw), &fields) != nil {
		return Definition{}, ErrInvalid
	}
	return Definition{ID: id, Name: name, Identifier: identifier, RegistrationEnabled: registration == 1, AuthMethods: methods, ProviderIDs: providerIDs, TrustedMFAProviderIDs: trustedMFAProviderIDs, Fields: fields, Enabled: enabled == 1, OIDCEnabled: oidcEnabled == 1, ForceMFA: forceMFA == 1, Revision: revision}, nil
}

func decodeUser(row []any) (User, string, error) {
	if len(row) != 7 {
		return User{}, "", ErrInvalid
	}
	id, ok1 := row[0].(string)
	collectionID, ok2 := row[1].(string)
	identifier, ok3 := row[2].(string)
	phc, ok4 := row[3].(string)
	fieldsRaw, ok5 := row[4].(string)
	disabled, ok6 := row[5].(int64)
	created, ok7 := row[6].(int64)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return User{}, "", ErrInvalid
	}
	var fields map[string]any
	if json.Unmarshal([]byte(fieldsRaw), &fields) != nil {
		return User{}, "", ErrInvalid
	}
	return User{ID: id, CollectionID: collectionID, Identifier: identifier, Fields: fields, Disabled: disabled == 1, CreatedAt: time.UnixMilli(created).UTC()}, phc, nil
}

func decodeAPIKeyUser(row []any) (User, string, error) {
	if len(row) != 7 {
		return User{}, "", ErrInvalid
	}
	id, ok1 := row[0].(string)
	collectionID, ok2 := row[1].(string)
	identifier, ok3 := row[2].(string)
	digest, ok4 := row[3].(string)
	fieldsRaw, ok5 := row[4].(string)
	disabled, ok6 := row[5].(int64)
	created, ok7 := row[6].(int64)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return User{}, "", ErrInvalid
	}
	var fields map[string]any
	if json.Unmarshal([]byte(fieldsRaw), &fields) != nil {
		return User{}, "", ErrInvalid
	}
	return User{ID: id, CollectionID: collectionID, Identifier: identifier, Fields: fields, Disabled: disabled == 1, CreatedAt: time.UnixMilli(created).UTC()}, digest, nil
}

func collectionGuard(guard func() (string, []any)) (string, []any) {
	if guard == nil {
		return "1", nil
	}
	g, args := guard()
	if strings.TrimSpace(g) == "" {
		return "0", nil
	}
	return "(" + g + ")", args
}

func (s *Store) hasExternalLink(ctx context.Context, collectionID, providerID string) (bool, error) {
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT EXISTS(SELECT 1 FROM login_collection_external_links WHERE collection_id=? AND provider_id=?)`,
		Args: []any{collectionID, providerID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return false, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		return false, ErrInvalid
	}
	linked, ok := result.Rows[0][0].(int64)
	if !ok {
		return false, ErrInvalid
	}
	return linked == 1, nil
}

func boolInt(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

func newToken() (string, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	return token, tokenDigestValue(raw[:]), nil
}

func tokenDigest(token string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return "", ErrUnauthorized
	}
	return tokenDigestValue(raw), nil
}

func tokenDigestValue(raw []byte) string {
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomID() string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand unavailable: %v", err))
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func newRecordID() string { return randomID() }
