package oauth

import (
	"context"
	"log/slog"

	"github.com/mrchypark/rhiza"
)

type tokenIssuedEventContextKey struct{}

// SetTokenIssued configures the post-issuance lifecycle event sink at startup.
func (s *Server) SetTokenIssued(sink func(context.Context, string, string, string) error) {
	s.tokenIssued = sink
}

// SetTokenIssuedStatement configures an audit event statement builder that is
// batched into the same Rhiza before-ack transaction as token issuance, cutting
// one full S3 commit cycle from every token request.
func (s *Server) SetTokenIssuedStatement(builder func(context.Context, string, string, string, string) (rhiza.SQLStatement, bool, error)) {
	s.tokenIssuedStatement = builder
}

func tokenIssuedStatementFrom(ctx context.Context) (rhiza.SQLStatement, bool) {
	stmt, ok := ctx.Value(tokenIssuedEventContextKey{}).(rhiza.SQLStatement)
	return stmt, ok
}

func (s *Server) emitTokenIssued(ctx context.Context, flow, clientID, subject string) error {
	if s.tokenIssued == nil {
		return nil
	}
	switch flow {
	case "authorization_code", "client_credentials", "password", TokenExchangeGrantType:
	case "urn:ietf:params:oauth:grant-type:device_code":
		// The pinned device grant logs event delivery failure without failing issuance.
		if err := s.tokenIssued(ctx, "device_code", clientID, subject); err != nil {
			slog.Error("Device token-issued event failed")
		}
		return nil
	default:
		return nil
	}
	return s.tokenIssued(ctx, flow, clientID, subject)
}
