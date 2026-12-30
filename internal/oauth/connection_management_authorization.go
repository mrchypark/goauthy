package oauth

import "net/http"

// AuthorizeConnectionManagement pins the first-party UI client separately from
// the runtime consumer selected by the owner in a consent form.
func (s *Server) AuthorizeConnectionManagement(r *http.Request, scope, audience, expectedClient string) (string, func() (string, []any), error) {
	if expectedClient == "" {
		return "", nil, ErrResourceAuthorization
	}
	owner, client, authority, err := s.authorizeResource(r, scope, audience, false)
	if err != nil || client != expectedClient {
		return "", nil, ErrResourceAuthorization
	}
	return owner, authority, nil
}
