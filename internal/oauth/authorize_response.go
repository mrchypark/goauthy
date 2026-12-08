package oauth

import (
	"net/http"
	"net/url"
)

// AuthorizationResponseWriter adds the RFC 9207 issuer identification to
// authorization responses. It only changes redirects carrying a code or error
// query parameter, so ordinary browser redirects remain untouched.
func (s *Server) AuthorizationResponseWriter(w http.ResponseWriter) http.ResponseWriter {
	if s == nil || s.oidc == nil || s.oidc.Issuer == "" {
		return w
	}
	return &authorizationIssuerWriter{ResponseWriter: w, issuer: s.oidc.Issuer}
}

type authorizationIssuerWriter struct {
	http.ResponseWriter
	issuer string
}

func (w *authorizationIssuerWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *authorizationIssuerWriter) WriteHeader(status int) {
	w.addIssuer()
	w.ResponseWriter.WriteHeader(status)
}

func (w *authorizationIssuerWriter) addIssuer() {
	location := w.Header().Get("Location")
	if location == "" {
		return
	}
	target, err := url.Parse(location)
	if err != nil || target.Scheme == "" {
		return
	}
	query := target.Query()
	if query.Get("code") == "" && query.Get("error") == "" {
		return
	}
	query.Set("iss", w.issuer)
	target.RawQuery = query.Encode()
	w.Header().Set("Location", target.String())
}
