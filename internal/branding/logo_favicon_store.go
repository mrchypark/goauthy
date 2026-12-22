package branding

import (
	"context"
	"crypto/rand"
	"encoding/base64"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func brandingRequestID(prefix string) (string, error) {
	requestIDBytes := make([]byte, 16)
	if _, err := rand.Read(requestIDBytes); err != nil {
		return "", err
	}
	return prefix + "/" + base64.RawURLEncoding.EncodeToString(requestIDBytes), nil
}

func validClientID(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ReplaceFaviconAuthorized replaces only the unified favicon asset and removes
// the legacy favicon row in the same guarded mutation. The caller owns any
// raster processing or SVG sanitization; this boundary accepts only the
// resulting WebP or sanitized SVG bytes.
func (s *ClientLogoStore) ReplaceFaviconAuthorized(ctx context.Context, clientID string, asset LogoAsset, keys *apikey.Store, principal *apikey.Principal) error {
	if s == nil || s.db == nil || !validClientID(clientID) {
		return ErrInvalidLogo
	}
	if keys == nil {
		return apikey.ErrForbidden
	}
	if err := validateFaviconAsset(asset); err != nil {
		return err
	}
	requestID, err := brandingRequestID("branding-favicon-replace")
	if err != nil {
		return err
	}
	exists, existsArgs := brandingClientExists(clientID)
	proofArgs := append([]any{requestID}, existsArgs...)
	proofArgs = append(proofArgs, requestID)
	statements := []rhiza.SQLStatement{{
		SQL:  `UPDATE api_key_mutation_guards SET request_id=request_id WHERE request_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: proofArgs,
	}, {
		SQL:  `DELETE FROM client_logos WHERE client_id=? AND res='favicon' AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{clientID}, append(existsArgs, requestID)...),
	}, {
		SQL:  `DELETE FROM client_favicons WHERE client_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{clientID}, append(existsArgs, requestID)...),
	}}
	updated := s.now().UTC().UnixMilli()
	statements = append(statements, rhiza.SQLStatement{
		SQL:  `INSERT INTO client_logos(client_id,res,content_type,data,updated) SELECT ?,?,?,?,? WHERE ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{clientID, asset.Resolution, asset.ContentType, append([]byte(nil), asset.Data...), updated}, append(existsArgs, requestID)...),
	})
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

// DeleteFaviconAuthorized removes the unified and legacy favicon rows for a
// client in one guarded mutation while preserving every nonfavicon asset.
func (s *ClientLogoStore) DeleteFaviconAuthorized(ctx context.Context, clientID string, keys *apikey.Store, principal *apikey.Principal) error {
	if s == nil || s.db == nil || !validClientID(clientID) {
		return ErrLogoNotFound
	}
	if keys == nil {
		return apikey.ErrForbidden
	}
	requestID, err := brandingRequestID("branding-favicon-delete")
	if err != nil {
		return err
	}
	exists, existsArgs := brandingClientExists(clientID)
	proofArgs := append([]any{requestID}, existsArgs...)
	proofArgs = append(proofArgs, requestID)
	statements := []rhiza.SQLStatement{{
		SQL:  `UPDATE api_key_mutation_guards SET request_id=request_id WHERE request_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: proofArgs,
	}, {
		SQL:  `DELETE FROM client_logos WHERE client_id=? AND res='favicon' AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{clientID}, append(existsArgs, requestID)...),
	}, {
		SQL:  `DELETE FROM client_favicons WHERE client_id=? AND ` + exists + ` AND ` + apikey.GuardExistsSQL(),
		Args: append([]any{clientID}, append(existsArgs, requestID)...),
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

// GetGlobalFavicon reads the common favicon from global_brand_logos without consulting client records.
func (s *ClientLogoStore) GetGlobalFavicon(ctx context.Context) (StoredLogo, error) {
	if s == nil || storage.IsNilDatabase(s.db) {
		return StoredLogo{}, ErrLogoNotFound
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT res,content_type,data,updated FROM global_brand_logos WHERE client_id=? AND res='favicon' LIMIT 1`, Args: []any{GlobalBrandID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return StoredLogo{}, err
	}
	if len(result.Rows) == 0 {
		return StoredLogo{}, ErrLogoNotFound
	}
	return storedLogoFromRow(result.Rows[0])
}

// ReplaceGlobalFaviconAuthorized replaces only the global favicon in global_brand_logos.
func (s *ClientLogoStore) ReplaceGlobalFaviconAuthorized(ctx context.Context, asset LogoAsset, keys *apikey.Store, principal *apikey.Principal) error {
	if s == nil || storage.IsNilDatabase(s.db) {
		return ErrInvalidLogo
	}
	if keys == nil {
		return apikey.ErrForbidden
	}
	if err := validateFaviconAsset(asset); err != nil {
		return err
	}
	requestID, err := brandingRequestID("branding-global-favicon-replace")
	if err != nil {
		return err
	}
	updated := s.now().UTC().UnixMilli()
	statements := []rhiza.SQLStatement{{
		SQL:  `UPDATE api_key_mutation_guards SET request_id=request_id WHERE request_id=? AND ` + apikey.GuardExistsSQL(),
		Args: []any{requestID, requestID},
	}, {
		SQL:  `DELETE FROM global_brand_logos WHERE client_id=? AND res='favicon' AND ` + apikey.GuardExistsSQL(),
		Args: []any{GlobalBrandID, requestID},
	}, {
		SQL:  `INSERT INTO global_brand_logos(client_id,res,content_type,data,updated) SELECT ?,?,?,?,? WHERE ` + apikey.GuardExistsSQL(),
		Args: []any{GlobalBrandID, asset.Resolution, asset.ContentType, append([]byte(nil), asset.Data...), updated, requestID},
	}}
	_, authorized, err := keys.RunMutation(ctx, principal, "Clients", apikey.Update, requestID, statements)
	if err != nil {
		return err
	}
	if !authorized {
		return apikey.ErrForbidden
	}
	return nil
}

// DeleteGlobalFaviconAuthorized removes the global favicon while preserving global logos.
func (s *ClientLogoStore) DeleteGlobalFaviconAuthorized(ctx context.Context, keys *apikey.Store, principal *apikey.Principal) error {
	if s == nil || storage.IsNilDatabase(s.db) {
		return ErrLogoNotFound
	}
	if keys == nil {
		return apikey.ErrForbidden
	}
	requestID, err := brandingRequestID("branding-global-favicon-delete")
	if err != nil {
		return err
	}
	statements := []rhiza.SQLStatement{{
		SQL:  `UPDATE api_key_mutation_guards SET request_id=request_id WHERE request_id=? AND ` + apikey.GuardExistsSQL(),
		Args: []any{requestID, requestID},
	}, {
		SQL:  `DELETE FROM global_brand_logos WHERE client_id=? AND res='favicon' AND ` + apikey.GuardExistsSQL(),
		Args: []any{GlobalBrandID, requestID},
	}}
	_, authorized, err := keys.RunMutation(ctx, principal, "Clients", apikey.Update, requestID, statements)
	if err != nil {
		return err
	}
	if !authorized {
		return apikey.ErrForbidden
	}
	return nil
}

func validateFaviconAsset(asset LogoAsset) error {
	if asset.Resolution != "favicon" || len(asset.Data) == 0 {
		return ErrInvalidLogo
	}
	if asset.ContentType != "image/webp" && asset.ContentType != "image/svg+xml" {
		return ErrInvalidLogo
	}
	return nil
}
