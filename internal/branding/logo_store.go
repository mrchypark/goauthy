package branding

import (
	"context"
	"errors"
	"time"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

var (
	ErrLogoNotFound = errors.New("logo not found")
	ErrInvalidLogo  = errors.New("invalid logo")
)

// StoredLogo is a validated logo asset together with its durable update time.
type StoredLogo struct {
	LogoAsset
	Updated int64
}

// ClientLogoStore persists independently replaceable logo resolutions.
type ClientLogoStore struct {
	db  storage.Database
	now func() time.Time
}

func NewClientLogoStore(db storage.Database) (*ClientLogoStore, error) {
	if storage.IsNilDatabase(db) {
		return nil, errors.New("client logo store requires database")
	}
	return &ClientLogoStore{db: db, now: time.Now}, nil
}

// Find returns the requested client asset. Nonfavicon requests fall back to
// the client's SVG asset when the requested raster resolution is absent.
func (s *ClientLogoStore) Find(ctx context.Context, clientID, resolution string) (StoredLogo, error) {
	return s.find(ctx, clientID, resolution, false)
}

func (s *ClientLogoStore) find(ctx context.Context, clientID, resolution string, inspectLegacy bool) (StoredLogo, error) {
	if s == nil || storage.IsNilDatabase(s.db) || !validClientID(clientID) || !validLogoResolution(resolution) {
		return StoredLogo{}, ErrLogoNotFound
	}
	query := `SELECT res,content_type,data,updated FROM client_logos WHERE client_id=? AND res=?`
	args := []any{clientID, resolution}
	if resolution != "favicon" {
		query = `SELECT res,content_type,data,updated FROM client_logos WHERE client_id=? AND res IN (?, 'svg') ORDER BY CASE WHEN res=? THEN 0 ELSE 1 END LIMIT 1`
		args = []any{clientID, resolution, resolution}
	}
	if clientID == GlobalBrandID && resolution != "favicon" && !inspectLegacy {
		query = `SELECT res,content_type,data,updated FROM (` + query + `) WHERE EXISTS(SELECT 1 FROM branding_legacy_resolution WHERE singleton=1)`
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: query, Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return StoredLogo{}, err
	}
	if len(result.Rows) == 0 {
		return StoredLogo{}, ErrLogoNotFound
	}
	return storedLogoFromRow(result.Rows[0])
}

// GetFallback returns the public client logo: small for the requested client,
// then small for the canonical global brand.
func (s *ClientLogoStore) GetFallback(ctx context.Context, clientID string) (StoredLogo, error) {
	if s == nil || storage.IsNilDatabase(s.db) || !validClientID(clientID) {
		return StoredLogo{}, ErrLogoNotFound
	}
	logo, err := s.Find(ctx, clientID, "small")
	if err == nil || !errors.Is(err, ErrLogoNotFound) {
		return logo, err
	}
	return s.GetGlobal(ctx)
}

// GetGlobal reads the common logo without consulting client records.
func (s *ClientLogoStore) GetGlobal(ctx context.Context) (StoredLogo, error) {
	if s == nil || storage.IsNilDatabase(s.db) {
		return StoredLogo{}, ErrLogoNotFound
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT res,content_type,data,updated FROM global_brand_logos WHERE client_id=? AND res IN ('small','svg') ORDER BY CASE WHEN res='small' THEN 0 ELSE 1 END LIMIT 1`, Args: []any{GlobalBrandID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return StoredLogo{}, err
	}
	if len(result.Rows) == 0 {
		return StoredLogo{}, ErrLogoNotFound
	}
	return storedLogoFromRow(result.Rows[0])
}

// ReplaceAuthorized validates the complete already-processed asset batch
// before atomically replacing all nonfavicon resolutions. Existing favicons
// are intentionally outside this replacement set.
func (s *ClientLogoStore) ReplaceAuthorized(ctx context.Context, clientID string, assets []LogoAsset, keys *apikey.Store, principal *apikey.Principal) error {
	return s.replaceAuthorized(ctx, clientID, assets, keys, principal, false)
}

func (s *ClientLogoStore) ReplaceGlobalAuthorized(ctx context.Context, assets []LogoAsset, keys *apikey.Store, principal *apikey.Principal) error {
	return s.replaceAuthorized(ctx, GlobalBrandID, assets, keys, principal, true)
}

func (s *ClientLogoStore) replaceAuthorized(ctx context.Context, clientID string, assets []LogoAsset, keys *apikey.Store, principal *apikey.Principal, global bool) error {
	if s == nil || storage.IsNilDatabase(s.db) || !validClientID(clientID) {
		return ErrInvalidLogo
	}
	if keys == nil {
		return apikey.ErrForbidden
	}
	validated, err := validateLogoBatch(assets)
	if err != nil {
		return err
	}
	requestID, err := brandingRequestID("branding-logo-replace")
	if err != nil {
		return err
	}
	exists, existsArgs := logoClientExists(clientID)
	table := "client_logos"
	if global {
		table, exists, existsArgs = "global_brand_logos", "1", nil
	}
	proofArgs := append([]any{requestID}, existsArgs...)
	proofArgs = append(proofArgs, requestID)
	statements := []rhiza.SQLStatement{{
		SQL:  `UPDATE api_key_mutation_guards SET request_id=request_id WHERE request_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: proofArgs,
	}, {
		SQL:  `DELETE FROM ` + table + ` WHERE client_id=? AND res!='favicon' AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{clientID}, append(existsArgs, requestID)...),
	}}
	if !global && clientID == GlobalBrandID {
		statements = append([]rhiza.SQLStatement{claimEmptyBranding(exists, existsArgs, requestID)}, statements...)
	}
	updated := s.now().UTC().UnixMilli()
	for _, asset := range validated {
		statements = append(statements, rhiza.SQLStatement{
			SQL:  `INSERT INTO ` + table + `(client_id,res,content_type,data,updated) SELECT ?,?,?,?,? WHERE ` + exists + ` AND ` + apikey.GuardExistsSQL(),
			Args: append([]any{clientID, asset.Resolution, asset.ContentType, append([]byte(nil), asset.Data...), updated}, append(existsArgs, requestID)...),
		})
	}
	response, authorized, err := keys.RunMutation(ctx, principal, "Clients", apikey.Update, requestID, statements)
	if err != nil {
		return err
	}
	if !authorized {
		return apikey.ErrForbidden
	}
	if response.RowsAffected < 3 {
		return clients.ErrNotFound
	}
	return nil
}

// DeleteAuthorized removes all nonfavicon resolutions while preserving the
// independently managed favicon.
func (s *ClientLogoStore) DeleteAuthorized(ctx context.Context, clientID string, keys *apikey.Store, principal *apikey.Principal) error {
	return s.deleteAuthorized(ctx, clientID, keys, principal, false)
}

func (s *ClientLogoStore) DeleteGlobalAuthorized(ctx context.Context, keys *apikey.Store, principal *apikey.Principal) error {
	return s.deleteAuthorized(ctx, GlobalBrandID, keys, principal, true)
}

func (s *ClientLogoStore) deleteAuthorized(ctx context.Context, clientID string, keys *apikey.Store, principal *apikey.Principal, global bool) error {
	if s == nil || storage.IsNilDatabase(s.db) || !validClientID(clientID) {
		return ErrLogoNotFound
	}
	if keys == nil {
		return apikey.ErrForbidden
	}
	requestID, err := brandingRequestID("branding-logo-delete")
	if err != nil {
		return err
	}
	exists, existsArgs := logoClientExists(clientID)
	table := "client_logos"
	if global {
		table, exists, existsArgs = "global_brand_logos", "1", nil
	}
	proofArgs := append([]any{requestID}, existsArgs...)
	proofArgs = append(proofArgs, requestID)
	statements := []rhiza.SQLStatement{{
		SQL:  `UPDATE api_key_mutation_guards SET request_id=request_id WHERE request_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: proofArgs,
	}, {
		SQL:  `DELETE FROM ` + table + ` WHERE client_id=? AND res!='favicon' AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{clientID}, append(existsArgs, requestID)...),
	}}
	if !global && clientID == GlobalBrandID {
		statements = append([]rhiza.SQLStatement{claimEmptyBranding(exists, existsArgs, requestID)}, statements...)
	}
	response, authorized, err := keys.RunMutation(ctx, principal, "Clients", apikey.Update, requestID, statements)
	if err != nil {
		return err
	}
	if !authorized {
		return apikey.ErrForbidden
	}
	if response.RowsAffected < 3 {
		return clients.ErrNotFound
	}
	return nil
}

func storedLogoFromRow(row []any) (StoredLogo, error) {
	if len(row) != 4 {
		return StoredLogo{}, errors.New("invalid logo result")
	}
	resolution, ok := row[0].(string)
	if !ok || !validLogoResolution(resolution) {
		return StoredLogo{}, errors.New("invalid logo resolution")
	}
	contentType, ok := row[1].(string)
	if !ok {
		return StoredLogo{}, errors.New("invalid logo content type")
	}
	data, ok := row[2].([]byte)
	if !ok || len(data) == 0 {
		return StoredLogo{}, errors.New("invalid logo data")
	}
	updated, ok := row[3].(int64)
	if !ok || updated < 0 {
		return StoredLogo{}, errors.New("invalid logo update time")
	}
	return StoredLogo{LogoAsset: LogoAsset{Resolution: resolution, ContentType: contentType, Data: append([]byte(nil), data...)}, Updated: updated}, nil
}

func validateLogoBatch(assets []LogoAsset) ([]LogoAsset, error) {
	if len(assets) == 0 {
		return nil, ErrInvalidLogo
	}
	seen := make(map[string]bool, len(assets))
	validated := make([]LogoAsset, 0, len(assets))
	hasSVG := false
	hasRaster := false
	for _, asset := range assets {
		if !validLogoResolution(asset.Resolution) || seen[asset.Resolution] || len(asset.Data) == 0 {
			return nil, ErrInvalidLogo
		}
		if asset.Resolution == "favicon" {
			return nil, ErrInvalidLogo
		}
		if (asset.Resolution == "svg") != (asset.ContentType == "image/svg+xml") || asset.Resolution != "svg" && asset.ContentType != "image/webp" {
			return nil, ErrInvalidLogo
		}
		seen[asset.Resolution] = true
		if asset.Resolution == "svg" {
			hasSVG = true
		} else {
			hasRaster = true
		}
		asset.Data = append([]byte(nil), asset.Data...)
		validated = append(validated, asset)
	}
	if hasSVG && hasRaster {
		return nil, ErrInvalidLogo
	}
	return validated, nil
}

func validLogoResolution(value string) bool {
	switch value {
	case "small", "medium", "large", "custom", "svg", "favicon":
		return true
	default:
		return false
	}
}

func logoClientExists(clientID string) (string, []any) {
	exists, args := brandingClientExists(clientID)
	if clientID == GlobalBrandID {
		exists += ` AND (EXISTS(SELECT 1 FROM branding_legacy_resolution WHERE singleton=1) OR (NOT EXISTS(SELECT 1 FROM client_themes WHERE client_id='goauthy') AND NOT EXISTS(SELECT 1 FROM client_logos WHERE client_id='goauthy' AND res!='favicon')))`
	}
	return exists, args
}

func brandingClientExists(clientID string) (string, []any) {
	return `(EXISTS(SELECT 1 FROM managed_oauth_clients WHERE id=? AND deleted=0) OR EXISTS(SELECT 1 FROM managed_oauth_client_bootstrap WHERE id=?) OR EXISTS(SELECT 1 FROM dynamic_oauth_clients WHERE client_id=?))`, []any{clientID, clientID, clientID}
}

func claimEmptyBranding(exists string, args []any, requestID string) rhiza.SQLStatement {
	return rhiza.SQLStatement{SQL: `INSERT OR IGNORE INTO branding_legacy_resolution(singleton) SELECT 1 WHERE ` + exists + ` AND ` + apikey.GuardExistsSQL(), Args: append(append([]any{}, args...), requestID)}
}

// FindDark returns the requested client dark-mode logo asset, falling back to
// its dark SVG asset when the requested raster resolution is absent.
func (s *ClientLogoStore) FindDark(ctx context.Context, clientID, resolution string) (StoredLogo, error) {
	if s == nil || storage.IsNilDatabase(s.db) || !validClientID(clientID) || !validLogoResolution(resolution) || resolution == "favicon" {
		return StoredLogo{}, ErrLogoNotFound
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT res,content_type,data,updated FROM brand_dark_logos WHERE scope='client' AND client_id=? AND res IN (?, 'svg') ORDER BY CASE WHEN res=? THEN 0 ELSE 1 END LIMIT 1`,
		Args:        []any{clientID, resolution, resolution},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return StoredLogo{}, err
	}
	if len(result.Rows) == 0 {
		return StoredLogo{}, ErrLogoNotFound
	}
	return storedLogoFromRow(result.Rows[0])
}

// GetDarkFallback returns the public client dark-mode logo: small for the
// requested client, then small for the canonical global brand.
func (s *ClientLogoStore) GetDarkFallback(ctx context.Context, clientID string) (StoredLogo, error) {
	if s == nil || storage.IsNilDatabase(s.db) || !validClientID(clientID) {
		return StoredLogo{}, ErrLogoNotFound
	}
	logo, err := s.FindDark(ctx, clientID, "small")
	if err == nil || !errors.Is(err, ErrLogoNotFound) {
		return logo, err
	}
	return s.GetDarkGlobal(ctx)
}

// GetDarkGlobal reads the common dark-mode logo without consulting client records.
func (s *ClientLogoStore) GetDarkGlobal(ctx context.Context) (StoredLogo, error) {
	if s == nil || storage.IsNilDatabase(s.db) {
		return StoredLogo{}, ErrLogoNotFound
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT res,content_type,data,updated FROM brand_dark_logos WHERE scope='global' AND client_id=? AND res IN ('small','svg') ORDER BY CASE WHEN res='small' THEN 0 ELSE 1 END LIMIT 1`,
		Args:        []any{GlobalBrandID},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return StoredLogo{}, err
	}
	if len(result.Rows) == 0 {
		return StoredLogo{}, ErrLogoNotFound
	}
	return storedLogoFromRow(result.Rows[0])
}

func (s *ClientLogoStore) ReplaceDarkAuthorized(ctx context.Context, clientID string, assets []LogoAsset, keys *apikey.Store, principal *apikey.Principal) error {
	return s.replaceDarkAuthorized(ctx, clientID, assets, keys, principal, false)
}

func (s *ClientLogoStore) ReplaceGlobalDarkAuthorized(ctx context.Context, assets []LogoAsset, keys *apikey.Store, principal *apikey.Principal) error {
	return s.replaceDarkAuthorized(ctx, GlobalBrandID, assets, keys, principal, true)
}

func (s *ClientLogoStore) replaceDarkAuthorized(ctx context.Context, clientID string, assets []LogoAsset, keys *apikey.Store, principal *apikey.Principal, global bool) error {
	if s == nil || storage.IsNilDatabase(s.db) || !validClientID(clientID) {
		return ErrInvalidLogo
	}
	if keys == nil {
		return apikey.ErrForbidden
	}
	validated, err := validateLogoBatch(assets)
	if err != nil {
		return err
	}
	requestID, err := brandingRequestID("branding-dark-logo-replace")
	if err != nil {
		return err
	}
	scope := "client"
	exists, existsArgs := brandingClientExists(clientID)
	if global {
		scope, exists, existsArgs = "global", "1", nil
	}
	proofArgs := append([]any{requestID}, existsArgs...)
	proofArgs = append(proofArgs, requestID)
	statements := []rhiza.SQLStatement{{
		SQL:  `UPDATE api_key_mutation_guards SET request_id=request_id WHERE request_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: proofArgs,
	}, {
		SQL:  `DELETE FROM brand_dark_logos WHERE scope=? AND client_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{scope, clientID}, append(existsArgs, requestID)...),
	}}
	updated := s.now().UTC().UnixMilli()
	for _, asset := range validated {
		statements = append(statements, rhiza.SQLStatement{
			SQL:  `INSERT INTO brand_dark_logos(scope,client_id,res,content_type,data,updated) SELECT ?,?,?,?,?,? WHERE ` + exists + ` AND ` + apikey.GuardExistsSQL(),
			Args: append([]any{scope, clientID, asset.Resolution, asset.ContentType, append([]byte(nil), asset.Data...), updated}, append(existsArgs, requestID)...),
		})
	}
	response, authorized, err := keys.RunMutation(ctx, principal, "Clients", apikey.Update, requestID, statements)
	if err != nil {
		return err
	}
	if !authorized {
		return apikey.ErrForbidden
	}
	if response.RowsAffected < 3 {
		return clients.ErrNotFound
	}
	return nil
}

func (s *ClientLogoStore) DeleteDarkAuthorized(ctx context.Context, clientID string, keys *apikey.Store, principal *apikey.Principal) error {
	return s.deleteDarkAuthorized(ctx, clientID, keys, principal, false)
}

func (s *ClientLogoStore) DeleteGlobalDarkAuthorized(ctx context.Context, keys *apikey.Store, principal *apikey.Principal) error {
	return s.deleteDarkAuthorized(ctx, GlobalBrandID, keys, principal, true)
}

func (s *ClientLogoStore) deleteDarkAuthorized(ctx context.Context, clientID string, keys *apikey.Store, principal *apikey.Principal, global bool) error {
	if s == nil || storage.IsNilDatabase(s.db) || !validClientID(clientID) {
		return ErrLogoNotFound
	}
	if keys == nil {
		return apikey.ErrForbidden
	}
	requestID, err := brandingRequestID("branding-dark-logo-delete")
	if err != nil {
		return err
	}
	scope := "client"
	exists, existsArgs := brandingClientExists(clientID)
	if global {
		scope, exists, existsArgs = "global", "1", nil
	}
	proofArgs := append([]any{requestID}, existsArgs...)
	proofArgs = append(proofArgs, requestID)
	statements := []rhiza.SQLStatement{{
		SQL:  `UPDATE api_key_mutation_guards SET request_id=request_id WHERE request_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: proofArgs,
	}, {
		SQL:  `DELETE FROM brand_dark_logos WHERE scope=? AND client_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{scope, clientID}, append(existsArgs, requestID)...),
	}}
	response, authorized, err := keys.RunMutation(ctx, principal, "Clients", apikey.Update, requestID, statements)
	if err != nil {
		return err
	}
	if !authorized {
		return apikey.ErrForbidden
	}
	if response.RowsAffected < 3 {
		return clients.ErrNotFound
	}
	return nil
}

type brandAssetTimestamps struct {
	lightUpdated   int64
	hasLight       bool
	darkUpdated    int64
	hasDark        bool
	faviconUpdated int64
	hasFavicon     bool
}

// brandAssetMetadata fetches only updated timestamps (never BLOB data) for
// Brand() URL construction in a single linearizable query.
func (s *ClientLogoStore) brandAssetMetadata(ctx context.Context, clientID string) (brandAssetTimestamps, error) {
	var meta brandAssetTimestamps
	if s == nil || storage.IsNilDatabase(s.db) {
		return meta, nil
	}
	var sqlQuery string
	var args []any
	if clientID == "" {
		sqlQuery = `SELECT
			(SELECT updated FROM global_brand_logos WHERE client_id=? AND res IN ('small','svg') ORDER BY CASE WHEN res='small' THEN 0 ELSE 1 END LIMIT 1),
			(SELECT updated FROM brand_dark_logos WHERE scope='global' AND client_id=? AND res IN ('small','svg') ORDER BY CASE WHEN res='small' THEN 0 ELSE 1 END LIMIT 1),
			(SELECT updated FROM global_brand_logos WHERE client_id=? AND res='favicon' LIMIT 1)`
		args = []any{GlobalBrandID, GlobalBrandID, GlobalBrandID}
	} else {
		if !validClientID(clientID) {
			return meta, nil
		}
		clientLight := `SELECT updated FROM client_logos WHERE client_id=? AND res IN ('small','svg') ORDER BY CASE WHEN res='small' THEN 0 ELSE 1 END LIMIT 1`
		if clientID == GlobalBrandID {
			clientLight = `SELECT updated FROM (` + clientLight + `) WHERE EXISTS(SELECT 1 FROM branding_legacy_resolution WHERE singleton=1)`
		}
		clientDark := `SELECT updated FROM brand_dark_logos WHERE scope='client' AND client_id=? AND res IN ('small','svg') ORDER BY CASE WHEN res='small' THEN 0 ELSE 1 END LIMIT 1`
		globalLight := `SELECT updated FROM global_brand_logos WHERE client_id=? AND res IN ('small','svg') ORDER BY CASE WHEN res='small' THEN 0 ELSE 1 END LIMIT 1`
		globalDark := `SELECT updated FROM brand_dark_logos WHERE scope='global' AND client_id=? AND res IN ('small','svg') ORDER BY CASE WHEN res='small' THEN 0 ELSE 1 END LIMIT 1`
		clientFav := `SELECT updated FROM client_logos WHERE client_id=? AND res='favicon' LIMIT 1`
		sqlQuery = `SELECT
			(` + clientLight + `),
			(` + globalLight + `),
			(` + clientDark + `),
			(` + globalDark + `),
			(` + clientFav + `)`
		args = []any{clientID, GlobalBrandID, clientID, GlobalBrandID, clientID}
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: sqlQuery, Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return meta, err
	}
	if len(result.Rows) == 0 {
		return meta, nil
	}
	row := result.Rows[0]
	if clientID == "" {
		if v, ok := row[0].(int64); ok {
			meta.lightUpdated, meta.hasLight = v, true
		}
		if v, ok := row[1].(int64); ok {
			meta.darkUpdated, meta.hasDark = v, true
		}
		if v, ok := row[2].(int64); ok {
			meta.faviconUpdated, meta.hasFavicon = v, true
		}
		return meta, nil
	}
	clientLightVal, hasClientLight := row[0].(int64)
	globalLightVal, hasGlobalLight := row[1].(int64)
	clientDarkVal, hasClientDark := row[2].(int64)
	globalDarkVal, hasGlobalDark := row[3].(int64)
	if hasClientLight {
		meta.lightUpdated, meta.hasLight = clientLightVal, true
		// Never mix a client's custom light logo with the global dark logo.
		if hasClientDark {
			meta.darkUpdated, meta.hasDark = clientDarkVal, true
		}
	} else {
		if hasGlobalLight {
			meta.lightUpdated, meta.hasLight = globalLightVal, true
		}
		if hasClientDark {
			meta.darkUpdated, meta.hasDark = clientDarkVal, true
		} else if hasGlobalDark {
			meta.darkUpdated, meta.hasDark = globalDarkVal, true
		}
	}
	if v, ok := row[4].(int64); ok {
		meta.faviconUpdated, meta.hasFavicon = v, true
	}
	return meta, nil
}
