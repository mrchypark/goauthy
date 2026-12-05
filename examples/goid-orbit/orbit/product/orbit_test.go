package orbit

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testProduct(t *testing.T, issuer, dataPath string) *product {
	t.Helper()
	u, err := url.Parse(issuer)
	if err != nil {
		t.Fatal(err)
	}
	return &product{issuer: u, origin: u, secure: true, dataPath: dataPath, pending: make(map[string]pendingLogin), sessions: make(map[string]session), boards: make(map[string]board)}
}

func taskRequest(t *testing.T, p *product, path, sessionID, csrf string, form url.Values) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", p.origin.String())
	r.AddCookie(&http.Cookie{Name: p.sessionCookieName(), Value: sessionID})
	return r
}

func TestTaskOwnerIsolationAndPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".orbit", "data.json")
	p := testProduct(t, "https://orbit.example.test", path)
	p.sessions["alice"] = session{subject: "same-subject", csrf: "alice-csrf", expires: time.Now().Add(time.Hour)}
	p.sessions["bob"] = session{subject: "bob", csrf: "bob-csrf", expires: time.Now().Add(time.Hour)}
	aliceKey := p.subjectKey("same-subject")
	bobKey := p.subjectKey("bob")
	p.boards[aliceKey] = board{Project: "Alice", Tasks: []task{{ID: "alice-task", Title: "Private task"}}}
	p.boards[bobKey] = board{Project: "Bob"}
	if err := p.saveLocked(); err != nil {
		t.Fatal(err)
	}

	for _, entry := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Dir(path), 0700}, {path, 0600}} {
		info, err := os.Stat(entry.path)
		if err != nil || info.Mode().Perm() != entry.mode {
			t.Fatalf("persistence permissions %s: info=%v err=%v", entry.path, info, err)
		}
	}

	create := httptest.NewRecorder()
	p.createTask(create, taskRequest(t, p, "/app/tasks", "alice", "alice-csrf", url.Values{"csrf": {"alice-csrf"}, "title": {"GOID 연동 작업"}}))
	if create.Code != http.StatusSeeOther {
		t.Fatalf("create status = %d", create.Code)
	}
	if len(p.boards[aliceKey].Tasks) != 2 {
		t.Fatal("alice task was not created")
	}

	foreign := httptest.NewRecorder()
	p.toggleTask(foreign, taskRequest(t, p, "/app/tasks/alice-task/toggle", "bob", "bob-csrf", url.Values{"csrf": {"bob-csrf"}}))
	if foreign.Code != http.StatusNotFound || p.boards[aliceKey].Tasks[0].Completed {
		t.Fatal("bob changed alice task")
	}

	toggle := httptest.NewRecorder()
	p.toggleTask(toggle, taskRequest(t, p, "/app/tasks/alice-task/toggle", "alice", "alice-csrf", url.Values{"csrf": {"alice-csrf"}}))
	if toggle.Code != http.StatusSeeOther || !p.boards[aliceKey].Tasks[0].Completed {
		t.Fatal("alice task did not toggle")
	}

	reloaded := testProduct(t, "https://orbit.example.test", path)
	if err := reloaded.load(); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.boards[aliceKey]; len(got.Tasks) != 2 || got.Tasks[1].Title != "GOID 연동 작업" || !got.Tasks[0].Completed {
		t.Fatalf("persisted alice board = %#v", got)
	}
	otherIssuer := testProduct(t, "https://other.example.test", path)
	if err := otherIssuer.load(); err != nil {
		t.Fatal(err)
	}
	if _, ok := otherIssuer.boards[otherIssuer.subjectKey("same-subject")]; ok {
		t.Fatal("same subject from another issuer received alice board")
	}
}

func TestTaskMutationsRequireOriginCSRFAndRollback(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocked, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	p := testProduct(t, "https://orbit.example.test", filepath.Join(blocked, "orbit.json"))
	p.sessions["alice"] = session{subject: "alice", csrf: "csrf", expires: time.Now().Add(time.Hour)}
	key := p.subjectKey("alice")
	p.boards[key] = board{Project: "Alice", Tasks: []task{{ID: "task", Title: "Keep me"}}}

	wrongOrigin := taskRequest(t, p, "/app/tasks", "alice", "csrf", url.Values{"csrf": {"csrf"}, "title": {"blocked"}})
	wrongOrigin.Header.Set("Origin", "https://evil.example.test")
	recorder := httptest.NewRecorder()
	p.createTask(recorder, wrongOrigin)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("wrong origin status = %d", recorder.Code)
	}

	badCSRF := httptest.NewRecorder()
	p.createTask(badCSRF, taskRequest(t, p, "/app/tasks", "alice", "bad", url.Values{"csrf": {"bad"}, "title": {"blocked"}}))
	if badCSRF.Code != http.StatusForbidden {
		t.Fatalf("bad CSRF status = %d", badCSRF.Code)
	}

	failed := httptest.NewRecorder()
	p.createTask(failed, taskRequest(t, p, "/app/tasks", "alice", "csrf", url.Values{"csrf": {"csrf"}, "title": {"not persisted"}}))
	if failed.Code != http.StatusInternalServerError || len(p.boards[key].Tasks) != 1 {
		t.Fatalf("failed write left board changed: status=%d board=%#v", failed.Code, p.boards[key])
	}
}

func TestStandaloneProductServesItsOwnAssets(t *testing.T) {
	h, err := New(Config{Issuer: "https://id.example.test", Origin: "https://orbit.example.test", ClientID: "ORBIT", ClientSecret: "test-only-client-secret", HTTPClient: http.DefaultClient, DataFile: filepath.Join(t.TempDir(), "orbit.json")})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, kind string }{{"/app/projects", "text/html"}, {"/app/style.css", "text/css"}, {"/app/logo.png", "image/png"}} {
		t.Run(tc.path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://orbit.example.test"+tc.path, nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), tc.kind) || w.Body.Len() == 0 {
				t.Fatalf("standalone asset status=%d type=%s", w.Code, w.Header().Get("Content-Type"))
			}
			if tc.path == "/app/projects" {
				if strings.Contains(w.Body.String(), "<style>") || !strings.Contains(w.Body.String(), `href="/app/style.css"`) || !strings.Contains(w.Body.String(), `src="/app/logo.png"`) {
					t.Fatal("standalone page depends on blocked inline styles or external GoAuthy assets")
				}
			}
		})
	}
}
