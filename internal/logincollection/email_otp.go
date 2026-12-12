package logincollection

import (
	"context"
	"slices"
	"strings"
	"time"
)

const emailOTPTTL = 5 * time.Minute

// emailOTPSender is the narrow recovery boundary a user table needs. The
// subject keys the one-time code so codes issued for another table or for the
// global identity store cannot be verified here.
type emailOTPSender interface {
	SendOTPForSubject(ctx context.Context, subject, email, lang string, expiresAt time.Time) error
	VerifyOTPCode(ctx context.Context, subject, code string) (bool, error)
}

// ConfigureEmailOTP enables table-scoped email OTP. Passing nil disables the
// method for new and updated definitions.
func (s *Store) ConfigureEmailOTP(sender emailOTPSender) {
	if s == nil {
		return
	}
	s.emailOTP = sender
}

func (s *Store) EmailOTPEnabled() bool {
	return s != nil && s.emailOTP != nil
}

func (s *Store) validateAuthMethodCapabilities(in DefinitionInput) error {
	if slices.Contains(in.AuthMethods, "passkey") && (s == nil || s.webauthn == nil) {
		return ErrInvalid
	}
	if slices.Contains(in.AuthMethods, "email_otp") {
		if s == nil || s.emailOTP == nil || in.Identifier != "email" {
			return ErrInvalid
		}
	}
	return nil
}

func emailOTPSubject(collectionID, userID string) string {
	return "user-table:" + collectionID + ":" + userID
}

func (s *Store) emailOTPDefinition(ctx context.Context, collectionID string) (Definition, error) {
	d, err := s.PublicDefinition(ctx, collectionID)
	if err != nil {
		return Definition{}, ErrUnauthorized
	}
	if !slices.Contains(d.AuthMethods, "email_otp") || d.Identifier != "email" || s.emailOTP == nil {
		return Definition{}, ErrUnauthorized
	}
	return d, nil
}

// RequestEmailOTP sends a one-time code when the identifier belongs to an
// active account. Callers must return the same neutral response when the
// account is absent, disabled, rate limited, or the sender fails.
func (s *Store) RequestEmailOTP(ctx context.Context, collectionID, identifier, lang string) error {
	d, err := s.emailOTPDefinition(ctx, collectionID)
	if err != nil {
		return err
	}
	identifier, err = normalizeIdentifier(d.Identifier, identifier)
	if err != nil {
		return nil
	}
	user, err := s.userByIdentifier(ctx, collectionID, identifier)
	if err == nil {
		_ = s.emailOTP.SendOTPForSubject(ctx, emailOTPSubject(collectionID, user.ID), user.Identifier, lang, s.now().UTC().Add(emailOTPTTL))
	}
	return nil
}

func (s *Store) AuthenticateEmailOTP(ctx context.Context, collectionID, identifier, code string) (LoginSession, error) {
	d, err := s.emailOTPDefinition(ctx, collectionID)
	if err != nil {
		return LoginSession{}, ErrUnauthorized
	}
	identifier, err = normalizeIdentifier(d.Identifier, identifier)
	code = strings.TrimSpace(code)
	if err != nil || code == "" {
		return LoginSession{}, ErrUnauthorized
	}
	user, err := s.userByIdentifier(ctx, collectionID, identifier)
	if err != nil {
		return LoginSession{}, ErrUnauthorized
	}
	ok, err := s.emailOTP.VerifyOTPCode(ctx, emailOTPSubject(collectionID, user.ID), code)
	if err != nil || !ok {
		return LoginSession{}, ErrUnauthorized
	}
	return s.newSession(ctx, collectionID, user, "email_otp")
}
