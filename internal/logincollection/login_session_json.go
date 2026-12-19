package logincollection

import "encoding/json"

// Pending sessions carry only setup authority. Keep the account available to
// internal authentication callers without disclosing its profile in the login
// response before the required additional factor succeeds.
func (s LoginSession) MarshalJSON() ([]byte, error) {
	type sessionJSON LoginSession
	if !s.PendingMFA {
		return json.Marshal(sessionJSON(s))
	}
	return json.Marshal(struct {
		sessionJSON
		User *User `json:"user,omitempty"`
	}{sessionJSON: sessionJSON(s)})
}
