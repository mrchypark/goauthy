package oauth

import (
	"context"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestSessionRevocationReplacesPriorClientDelivery(t *testing.T) {
	for _, test := range []struct {
		name   string
		update string
	}{
		{name: "delivered", update: `delivered_at_unix_ms=1,last_error='done'`},
		{name: "failed", update: `attempts=3,failed_at_unix_ms=1,last_error='failed'`},
		{name: "in flight", update: `attempts=2,lease_token='old-lease',lease_until_unix_ms=9999999999999,last_error='sending'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, db := context.Background(), oauthTestDB(t)
			sid, clientID, oldEvent, newEvent := oidcTestSessionID(71), "client-1", "client-rebind-old", "logout-new"
			if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "session-revoke-replace-seed", Statements: []rhiza.SQLStatement{
				{SQL: `INSERT INTO browser_sessions(token_digest,subject,created_at_unix_ms,expires_at_unix_ms,last_seen_at_unix_ms) VALUES(?,'user-1',0,9999999999999,0)`, Args: []any{sid}},
				{SQL: `INSERT INTO oidc_session_clients(sid,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES(?,?,?,0,0,0)`, Args: []any{sid, clientID, "https://rp.example.test/logout"}},
				{SQL: `INSERT INTO oidc_backchannel_deliveries(event_id,client_id,sid,logout_uri,allow_private,allow_http,attempts,next_attempt_at_unix_ms,created_at_unix_ms) VALUES(?,?,?, ?,0,0,0,0,0)`, Args: []any{oldEvent, clientID, sid, "https://rp.example.test/logout"}},
			}}); err != nil {
				t.Fatal(err)
			}
			if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "session-revoke-replace-state", SQL: `UPDATE oidc_backchannel_deliveries SET ` + test.update + ` WHERE event_id=? AND client_id=?`, Args: []any{oldEvent, clientID}}); err != nil {
				t.Fatal(err)
			}
			statements, err := SessionRevocationStatements(sid, newEvent, time.Unix(1_800_000_000, 0).UTC())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "session-revoke-replace", Statements: statements}); err != nil {
				t.Fatal(err)
			}
			row, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT event_id,attempts,lease_token,lease_until_unix_ms,delivered_at_unix_ms,failed_at_unix_ms,last_error FROM oidc_backchannel_deliveries WHERE sid=? AND client_id=?`, Args: []any{sid, clientID}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(row.Rows) != 1 || len(row.Rows[0]) != 7 || row.Rows[0][0] != newEvent || row.Rows[0][1] != int64(0) || row.Rows[0][2] != nil || row.Rows[0][3] != nil || row.Rows[0][4] != nil || row.Rows[0][5] != nil || row.Rows[0][6] != nil {
				t.Fatalf("replacement delivery=%#v err=%v", row.Rows, err)
			}
			if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "session-revoke-stale-complete", SQL: `UPDATE oidc_backchannel_deliveries SET delivered_at_unix_ms=2 WHERE event_id=? AND client_id=? AND lease_token='old-lease'`, Args: []any{oldEvent, clientID}}); err != nil {
				t.Fatal(err)
			}
			state, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT revoked_at_unix_ms IS NOT NULL FROM browser_sessions WHERE token_digest=?),(SELECT COUNT(*) FROM oidc_session_clients WHERE sid=?),(SELECT delivered_at_unix_ms FROM oidc_backchannel_deliveries WHERE sid=? AND client_id=?)`, Args: []any{sid, sid, sid, clientID}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(state.Rows) != 1 || len(state.Rows[0]) != 3 || state.Rows[0][0] != int64(1) || state.Rows[0][1] != int64(0) || state.Rows[0][2] != nil {
				t.Fatalf("final revocation state=%#v err=%v", state.Rows, err)
			}
		})
	}
}
