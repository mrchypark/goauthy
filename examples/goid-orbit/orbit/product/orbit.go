// Package orbit provides the ORBIT project board relying party.
package orbit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	exampleassets "github.com/mrchypark/goauthy/examples/goid-orbit/assets"
	"github.com/mrchypark/goauthy/internal/oidc"
	sharedUI "github.com/mrchypark/goauthy/internal/ui"
	"golang.org/x/oauth2"
)

const SessionCookieName = "__Secure-orbit_product_session"

var logoPNG = exampleassets.ORBITLogo

//go:embed assets/style.css
var styleCSS []byte

const (
	transactionCookieName  = "__Secure-orbit_product_transaction"
	localSessionCookie     = "orbit_product_session"
	localTransactionCookie = "orbit_product_transaction"
	maxSessions            = 1024
	maxPending             = 1024
)

type Config struct {
	Issuer, Origin, ClientID, ClientSecret string
	HTTPClient                             *http.Client
	DataFile                               string
}

type pendingLogin struct {
	binding, verifier, nonce string
	expires                  time.Time
}

type session struct {
	subject, email, csrf string
	expires              time.Time
}

type task struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Completed bool   `json:"completed"`
}

type board struct {
	Project string `json:"project"`
	Tasks   []task `json:"tasks"`
}

type dataFile struct {
	Boards map[string]board `json:"boards"`
}

type product struct {
	issuer, origin *url.URL
	secure         bool
	oauth          oauth2.Config
	client         *http.Client
	dataPath       string
	mu             sync.Mutex
	pending        map[string]pendingLogin
	sessions       map[string]session
	boards         map[string]board
}

// New creates an ORBIT product handler with a separate OIDC relying-party session.
func New(cfg Config) (http.Handler, error) {
	issuer, err := validateURL(cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer: %w", err)
	}
	origin, err := validateURL(cfg.Origin)
	if err != nil {
		return nil, fmt.Errorf("invalid origin: %w", err)
	}
	if cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.HTTPClient == nil {
		return nil, errors.New("client ID, client secret, and HTTP client are required")
	}
	p := &product{issuer: issuer, origin: origin, secure: origin.Scheme == "https", client: cfg.HTTPClient, dataPath: cfg.DataFile,
		oauth:   oauth2.Config{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: origin.String() + "/app/callback", Scopes: []string{"openid", "email", "profile"}, Endpoint: oauth2.Endpoint{AuthURL: issuer.String() + "/oidc/authorize", TokenURL: issuer.String() + "/oidc/token", AuthStyle: oauth2.AuthStyleInHeader}},
		pending: make(map[string]pendingLogin), sessions: make(map[string]session), boards: make(map[string]board)}
	if err := p.load(); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	if err := sharedUI.BindAssets(mux); err != nil {
		return nil, err
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/app/projects", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /app/projects", p.projects)
	mux.HandleFunc("GET /app/login", p.login)
	mux.HandleFunc("GET /app/callback", p.callback)
	mux.HandleFunc("GET /app/style.css", serveAsset(styleCSS, "text/css; charset=utf-8"))
	mux.HandleFunc("GET /app/logo.png", serveAsset(logoPNG, "image/png"))
	mux.HandleFunc("POST /app/tasks", p.createTask)
	mux.HandleFunc("POST /app/tasks/{id}/toggle", p.toggleTask)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "strict-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		if r.Host != p.origin.Host {
			http.Error(w, "Use the configured ORBIT origin.", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func serveAsset(data []byte, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(data)
	}
}

func validateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, errors.New("must be an absolute origin")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("scheme must be HTTP or HTTPS")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && !isLoopback(u.Hostname()) {
		return nil, errors.New("HTTP origin must be loopback")
	}
	return u, nil
}

func isLoopback(host string) bool { ip := net.ParseIP(host); return ip != nil && ip.IsLoopback() }

func (p *product) cookie(w http.ResponseWriter, name, value, path string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, HttpOnly: true, Secure: p.secure, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

func (p *product) sessionCookieName() string {
	if p.secure {
		return SessionCookieName
	}
	return localSessionCookie
}

func (p *product) transactionCookieName() string {
	if p.secure {
		return transactionCookieName
	}
	return localTransactionCookie
}

func (p *product) subjectKey(subject string) string {
	sum := sha256.Sum256([]byte(p.issuer.String() + "\x00" + subject))
	return hex.EncodeToString(sum[:])
}

func (p *product) prune(now time.Time) {
	for state, pending := range p.pending {
		if !now.Before(pending.expires) {
			delete(p.pending, state)
		}
	}
	for id, current := range p.sessions {
		if !now.Before(current.expires) {
			delete(p.sessions, id)
		}
	}
}

func (p *product) login(w http.ResponseWriter, r *http.Request) {
	state, binding, nonce, verifier := rand.Text(), rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	now := time.Now()
	p.mu.Lock()
	p.prune(now)
	if len(p.pending) >= maxPending {
		p.mu.Unlock()
		http.Error(w, "Too many pending logins. Try again later.", http.StatusServiceUnavailable)
		return
	}
	p.pending[state] = pendingLogin{binding: binding, verifier: verifier, nonce: nonce, expires: now.Add(5 * time.Minute)}
	p.mu.Unlock()
	p.cookie(w, p.transactionCookieName(), binding, "/app/callback", 300)
	http.Redirect(w, r, p.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("nonce", nonce)), http.StatusSeeOther)
}

func (p *product) takePending(r *http.Request) (pendingLogin, bool) {
	q := r.URL.Query()
	state := q.Get("state")
	binding, err := r.Cookie(p.transactionCookieName())
	if err != nil || state == "" || len(q["state"]) != 1 || len(q["code"]) != 1 || q.Get("code") == "" || q.Has("error") {
		return pendingLogin{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(time.Now())
	pending, ok := p.pending[state]
	if !ok || subtle.ConstantTimeCompare([]byte(pending.binding), []byte(binding.Value)) != 1 {
		return pendingLogin{}, false
	}
	delete(p.pending, state)
	return pending, true
}

func (p *product) callback(w http.ResponseWriter, r *http.Request) {
	pending, ok := p.takePending(r)
	if !ok {
		http.Error(w, "Login callback is invalid or expired. Start again.", http.StatusBadRequest)
		return
	}
	p.cookie(w, p.transactionCookieName(), "", "/app/callback", -1)
	tokens, err := p.oauth.Exchange(context.WithValue(r.Context(), oauth2.HTTPClient, p.client), r.URL.Query().Get("code"), oauth2.VerifierOption(pending.verifier))
	if err != nil {
		http.Error(w, "ORBIT did not complete this login. Start again.", http.StatusBadGateway)
		return
	}
	current, err := p.verify(r.Context(), tokens, pending.nonce)
	if err != nil {
		http.Error(w, "ORBIT identity response did not validate. Start again.", http.StatusBadGateway)
		return
	}
	id := rand.Text()
	p.mu.Lock()
	p.prune(time.Now())
	if len(p.sessions) >= maxSessions {
		p.mu.Unlock()
		http.Error(w, "Too many product sessions. Try again later.", http.StatusServiceUnavailable)
		return
	}
	if old, err := r.Cookie(p.sessionCookieName()); err == nil {
		delete(p.sessions, old.Value)
	}
	p.sessions[id] = current
	boardKey := p.subjectKey(current.subject)
	if _, ok := p.boards[boardKey]; !ok {
		p.boards[boardKey] = board{Project: "ORBIT launch", Tasks: []task{{ID: rand.Text(), Title: "Review the project brief"}, {ID: rand.Text(), Title: "Share the next milestone"}}}
		if err := p.saveLocked(); err != nil {
			delete(p.sessions, id)
			p.mu.Unlock()
			http.Error(w, "Cannot prepare ORBIT projects.", http.StatusInternalServerError)
			return
		}
	}
	p.mu.Unlock()
	p.cookie(w, p.sessionCookieName(), id, "/", max(1, int(time.Until(current.expires).Seconds())))
	http.Redirect(w, r, "/app/projects", http.StatusSeeOther)
}

func (p *product) verify(ctx context.Context, tokens *oauth2.Token, nonce string) (session, error) {
	compact, _ := tokens.Extra("id_token").(string)
	if compact == "" || nonce == "" {
		return session{}, errors.New("missing identity response")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.issuer.String()+"/oidc/jwks.json", nil)
	if err != nil {
		return session{}, err
	}
	response, err := p.client.Do(req)
	if err != nil {
		return session{}, err
	}
	defer response.Body.Close()
	var keys jose.JSONWebKeySet
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&keys) != nil {
		return session{}, errors.New("cannot load signing keys")
	}
	claims, err := oidc.VerifyIDToken(compact, keys, p.issuer.String(), p.oauth.ClientID, time.Now())
	if err != nil || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 || (claims.AccessTokenHash != "" && claims.AccessTokenHash != oidc.AccessTokenHash(tokens.AccessToken)) {
		return session{}, errors.New("identity validation failed")
	}
	current := session{subject: claims.Subject, csrf: rand.Text(), expires: claims.ExpiresAt}
	if claims.Profile.Email != nil {
		current.email = *claims.Profile.Email
	}
	return current, nil
}

func (p *product) current(r *http.Request) (session, bool) {
	cookie, err := r.Cookie(p.sessionCookieName())
	if err != nil {
		return session{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(time.Now())
	current, ok := p.sessions[cookie.Value]
	return current, ok
}

func (p *product) projects(w http.ResponseWriter, r *http.Request) {
	data := pageData{}
	if current, ok := p.current(r); ok {
		p.mu.Lock()
		data = pageData{Session: pageSession{Subject: current.subject, Email: current.email, CSRF: current.csrf}, Board: p.boards[p.subjectKey(current.subject)]}
		p.mu.Unlock()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := page.Execute(w, data); err != nil {
		http.Error(w, "Cannot render ORBIT projects.", http.StatusInternalServerError)
	}
}

func (p *product) createTask(w http.ResponseWriter, r *http.Request) {
	current, ok := p.requireFormSession(w, r)
	if !ok {
		return
	}
	title := strings.TrimSpace(r.FormValue("title"))
	if title == "" || len([]rune(title)) > 200 {
		http.Error(w, "Task title is required and must be 200 characters or less.", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	key := p.subjectKey(current.subject)
	before := p.boards[key]
	b := cloneBoard(before)
	b.Tasks = append(b.Tasks, task{ID: rand.Text(), Title: title})
	p.boards[key] = b
	err := p.saveLocked()
	if err != nil {
		p.boards[key] = before
	}
	p.mu.Unlock()
	if err != nil {
		http.Error(w, "Cannot save ORBIT task.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/app/projects", http.StatusSeeOther)
}

func (p *product) toggleTask(w http.ResponseWriter, r *http.Request) {
	current, ok := p.requireFormSession(w, r)
	if !ok {
		return
	}
	tail := strings.TrimPrefix(r.URL.Path, "/app/tasks/")
	if !strings.HasSuffix(tail, "/toggle") {
		http.NotFound(w, r)
		return
	}
	id := strings.TrimSuffix(tail, "/toggle")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	p.mu.Lock()
	key := p.subjectKey(current.subject)
	before := p.boards[key]
	b := cloneBoard(before)
	found := false
	for i := range b.Tasks {
		if b.Tasks[i].ID == id {
			b.Tasks[i].Completed = !b.Tasks[i].Completed
			found = true
			break
		}
	}
	if found {
		p.boards[key] = b
	}
	err := p.saveLocked()
	if err != nil && found {
		p.boards[key] = before
	}
	p.mu.Unlock()
	if !found {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Cannot save ORBIT task.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/app/projects", http.StatusSeeOther)
}

func cloneBoard(in board) board {
	out := in
	out.Tasks = append([]task(nil), in.Tasks...)
	return out
}

func (p *product) requireFormSession(w http.ResponseWriter, r *http.Request) (session, bool) {
	if r.Header.Get("Origin") != p.origin.String() {
		http.Error(w, "ORBIT form origin is invalid.", http.StatusForbidden)
		return session{}, false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "ORBIT form is invalid.", http.StatusBadRequest)
		return session{}, false
	}
	current, ok := p.current(r)
	if !ok || subtle.ConstantTimeCompare([]byte(current.csrf), []byte(r.Form.Get("csrf"))) != 1 {
		http.Error(w, "ORBIT form session is invalid.", http.StatusForbidden)
		return session{}, false
	}
	return current, true
}

func (p *product) load() error {
	if p.dataPath == "" {
		return nil
	}
	info, err := os.Stat(p.dataPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("ORBIT data file must be owner-only")
	}
	f, err := os.Open(p.dataPath)
	if err != nil {
		return err
	}
	defer f.Close()
	var data dataFile
	if err := json.NewDecoder(io.LimitReader(f, 4<<20)).Decode(&data); err != nil {
		return err
	}
	if data.Boards != nil {
		p.boards = data.Boards
	}
	return nil
}

func (p *product) saveLocked() error {
	if p.dataPath == "" {
		return nil
	}
	encoded, err := json.Marshal(dataFile{Boards: p.boards})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.dataPath), 0700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(p.dataPath), ".orbit-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(encoded); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, p.dataPath)
}

type pageSession struct{ Subject, Email, CSRF string }
type pageData struct {
	Session pageSession
	Board   board
}

var page = template.Must(template.Must(sharedUI.NewTemplates("orbit")).Parse(`<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ORBIT 프로젝트</title>{{template "goauthy-head" ""}}<link rel="stylesheet" href="/app/style.css"></head><body><main class="orbit ui-stack"><header class="orbit-head"><div class="orbit-brand"><img class="orbit-logo" src="/app/logo.png" alt="ORBIT logo">ORBIT</div><span>프로젝트 작업 공간</span></header>{{if .Session.Subject}}<section id="orbit-workspace" class="orbit-card"><p id="orbit-account">{{if .Session.Email}}{{.Session.Email}}{{else}}{{.Session.Subject}}{{end}}</p><h1>{{.Board.Project}}</h1><form action="/app/tasks" method="post"><input type="hidden" name="csrf" value="{{.Session.CSRF}}"><label for="orbit-task-title">새 작업</label><input id="orbit-task-title" name="title" maxlength="200" required><button id="orbit-task-create" type="submit">작업 추가</button></form>{{range .Board.Tasks}}<div class="orbit-task" data-orbit-task-completed="{{.Completed}}"><span>{{.Title}}</span><form action="/app/tasks/{{.ID}}/toggle" method="post"><input type="hidden" name="csrf" value="{{$.Session.CSRF}}"><button type="submit" data-orbit-task-toggle>{{if .Completed}}완료 취소{{else}}완료하기{{end}}</button></form></div>{{end}}</section>{{else}}<section class="orbit-card"><p>팀의 프로젝트와 작업을 한곳에서</p><h1>ORBIT에서 업무를 시작하세요</h1><a id="orbit-product-login" href="/app/login">ORBIT에 로그인</a></section>{{end}}</main></body></html>`))
