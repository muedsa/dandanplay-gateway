package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "secret-token"

type upstreamState struct {
	calls     atomic.Int64
	mu        sync.Mutex
	lastPath  string
	lastQuery string
	lastAuth  string
	cdnURL    string
}

func (st *upstreamState) record(r *http.Request) {
	st.mu.Lock()
	st.lastPath = r.URL.Path
	st.lastQuery = r.URL.RawQuery
	st.lastAuth = r.Header.Get("Authorization")
	st.mu.Unlock()
}

func (st *upstreamState) lastRequest() (path, query, auth string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.lastPath, st.lastQuery, st.lastAuth
}

func testConfig(upstream string) config {
	cfg := defaultConfig()
	cfg.appID = "test-app"
	cfg.appSecret = "test-secret"
	cfg.tokens = []string{testToken}
	cfg.upstreamBase = upstream
	cfg.cacheBytes = 4 << 20
	cfg.maxItems = 128
	cfg.perTokenRPS = 100
	cfg.perTokenBurst = 100
	cfg.perIPRPM = 6000
	cfg.dailyBudget = 1000
	cfg.ttlSearch = time.Minute
	cfg.ttlComment = time.Minute
	cfg.ttlMatch = time.Minute
	cfg.allowPrivateRedirects = true
	return cfg
}

type testEnv struct {
	gateway *httptest.Server
	cdn     *httptest.Server
	state   *upstreamState
}

func startTestGateway(t *testing.T, mutate func(*config)) *testEnv {
	t.Helper()

	state := &upstreamState{}
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-AppId"); got != "" {
			t.Errorf("X-AppId leaked to the CDN: %q", got)
		}
		if got := r.Header.Get("X-Signature"); got != "" {
			t.Errorf("X-Signature leaked to the CDN: %q", got)
		}
		if got := r.Header.Get("X-AppSecret"); got != "" {
			t.Errorf("X-AppSecret leaked to the CDN: %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"count":42,"comments":[]}`)
	}))
	state.cdnURL = cdn.URL

	upstream := httptest.NewServer(newUpstreamHandler(state))
	cfg := testConfig(upstream.URL)
	if mutate != nil {
		mutate(&cfg)
	}

	srv, err := newServer(cfg, newLogger(io.Discard, "error"))
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	gateway := httptest.NewServer(srv)

	t.Cleanup(func() {
		gateway.Close()
		upstream.Close()
		cdn.Close()
	})

	return &testEnv{gateway: gateway, cdn: cdn, state: state}
}

func newUpstreamHandler(st *upstreamState) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v2/search/anime", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		st.record(r)
		if !verifyUpstreamAuth(r) {
			upstreamForbidden(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"animes":[]}`)
	})

	mux.HandleFunc("/api/v2/search/episodes", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		st.record(r)
		if !verifyUpstreamAuth(r) {
			upstreamForbidden(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"success":true,"animeTitle":%q}`, r.URL.Query().Get("anime"))
	})

	mux.HandleFunc("/api/v2/search/tag", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		st.record(r)
		if !verifyUpstreamAuth(r) {
			upstreamForbidden(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"tags":[]}`)
	})

	mux.HandleFunc("/api/v2/login", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		st.record(r)
		if !verifyUpstreamAuth(r) {
			upstreamForbidden(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"token":"user-jwt"}`)
	})

	mux.HandleFunc("/api/v2/bangumi/", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		if !verifyUpstreamAuth(r) {
			upstreamForbidden(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"bangumi":{"bangumiId":1}}`)
	})

	mux.HandleFunc("/api/v2/match", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		if !verifyUpstreamAuth(r) {
			upstreamForbidden(w)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"isMatched":true}`)
	})

	mux.HandleFunc("/api/v2/comment/123", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		if !verifyUpstreamAuth(r) {
			upstreamForbidden(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"count":42,"comments":[{"cid":1}]}`)
	})

	mux.HandleFunc("/api/v2/comment/999", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		if !verifyUpstreamAuth(r) {
			upstreamForbidden(w)
			return
		}
		http.Redirect(w, r, st.cdnURL+"/cdn/999.json", http.StatusFound)
	})

	mux.HandleFunc("/api/v2/comment/403", func(w http.ResponseWriter, r *http.Request) {
		st.calls.Add(1)
		w.Header().Set("X-Error-Message", "Invalid Signature")
		w.WriteHeader(http.StatusForbidden)
	})

	return mux
}

// verifyUpstreamAuth recomputes base64(sha256(appId+ts+path+secret)) from the
// incoming request. A mismatch also proves that the query string was *not*
// included in the signed path, because requests in these tests carry queries.
func verifyUpstreamAuth(r *http.Request) bool {
	if r.Header.Get("X-AppId") != "test-app" {
		return false
	}
	ts := r.Header.Get("X-Timestamp")
	sig := r.Header.Get("X-Signature")
	if ts == "" || sig == "" {
		return false
	}
	sum := sha256.Sum256([]byte("test-app" + ts + r.URL.Path + "test-secret"))
	return base64.StdEncoding.EncodeToString(sum[:]) == sig
}

func upstreamForbidden(w http.ResponseWriter) {
	w.Header().Set("X-Error-Message", "Invalid Signature")
	w.WriteHeader(http.StatusForbidden)
}

func TestSignatureMatchesReferenceVector(t *testing.T) {
	got := sign("test-app", 1735660800, "/api/v2/comment/123450001", "test-secret")
	want := "+zIrTiFIrMP4ChXEox5y+T6WJSNPlRYCFZxFXRQc53I="
	if got != want {
		t.Fatalf("sign() = %q, want %q", got, want)
	}
}

func TestHealthIsPublic(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/healthz", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if body := readAll(t, resp.Body); !strings.Contains(body, `"ok":true`) {
		t.Fatalf("unexpected body: %s", body)
	}
}

func TestAuthRequired(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/api/v2/search/episodes?anime=bocchi", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
}

func TestSearchIsCached(t *testing.T) {
	env := startTestGateway(t, nil)

	first := mustGet(t, env.gateway.URL+"/api/v2/search/episodes?anime=bocchi", testToken)
	defer first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first status = %d, want 200", first.StatusCode)
	}
	if body := readAll(t, first.Body); !strings.Contains(body, "bocchi") {
		t.Fatalf("unexpected first body: %s", body)
	}

	second := mustGet(t, env.gateway.URL+"/api/v2/search/episodes?anime=bocchi", testToken)
	defer second.Body.Close()
	if got := second.Header.Get("X-Cache"); got != "HIT" {
		t.Fatalf("X-Cache = %q, want HIT", got)
	}
	if calls := env.state.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
}

func TestPathAndQueryAreForwardedVerbatim(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/api/v2/search/anime?keyword=bocchi&v2=true&type=movie&evil=1", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	path, rawQuery, _ := env.state.lastRequest()
	if path != "/api/v2/search/anime" {
		t.Fatalf("upstream path = %q, want /api/v2/search/anime", path)
	}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		t.Fatalf("parse upstream query: %v", err)
	}
	if q.Get("v2") != "true" || q.Get("type") != "movie" {
		t.Fatalf("upstream query = %q, want v2=true and type=movie", rawQuery)
	}
	if q.Get("evil") != "" {
		t.Fatalf("unknown parameter was forwarded: %q", rawQuery)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustPost(t, env.gateway.URL+"/api/v2/search/anime", testToken, `{}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", resp.StatusCode)
	}
	if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", allow)
	}
}

func TestBangumiIsForwarded(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/api/v2/bangumi/4242", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if body := readAll(t, resp.Body); !strings.Contains(body, "bangumiId") {
		t.Fatalf("unexpected body: %s", body)
	}
}

func TestMatchIsForwarded(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustPost(t, env.gateway.URL+"/api/v2/match", testToken, `{"fileName":"[Sub] Bocchi - 01.mkv"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if body := readAll(t, resp.Body); !strings.Contains(body, "isMatched") {
		t.Fatalf("unexpected body: %s", body)
	}
}

func TestCommentBodyModeFollowsRedirectWithoutAuth(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/api/v2/comment/999", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if body := readAll(t, resp.Body); !strings.Contains(body, `"count":42`) {
		t.Fatalf("unexpected body: %s", body)
	}
}

func TestCommentRedirectMode(t *testing.T) {
	env := startTestGateway(t, func(c *config) { c.commentMode = "redirect" })

	resp := mustGetNoRedirect(t, env.gateway.URL+"/api/v2/comment/999", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	if !strings.HasPrefix(location, env.cdn.URL) {
		t.Fatalf("Location = %q, want prefix %q", location, env.cdn.URL)
	}
	if calls := env.state.calls.Load(); calls != 1 {
		t.Fatalf("upstream calls = %d, want 1", calls)
	}
}

func TestUpstreamAuthFailureIsMapped(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/api/v2/comment/403", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}

	var apiErr apiError
	if err := json.NewDecoder(resp.Body).Decode(&apiErr); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if apiErr.ErrorCode != "UPSTREAM_AUTH" {
		t.Fatalf("errorCode = %q, want UPSTREAM_AUTH", apiErr.ErrorCode)
	}
}

func TestRateLimit(t *testing.T) {
	env := startTestGateway(t, func(c *config) {
		c.perTokenBurst = 1
		c.perTokenRPS = 0.001
	})

	first := mustGet(t, env.gateway.URL+"/api/v2/search/anime?keyword=a", testToken)
	first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first status = %d, want 200", first.StatusCode)
	}

	second := mustGet(t, env.gateway.URL+"/api/v2/search/anime?keyword=b", testToken)
	defer second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", second.StatusCode)
	}
}

func TestDailyBudget(t *testing.T) {
	env := startTestGateway(t, func(c *config) { c.dailyBudget = 1 })

	first := mustGet(t, env.gateway.URL+"/api/v2/search/anime?keyword=a", testToken)
	first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first status = %d, want 200", first.StatusCode)
	}

	second := mustGet(t, env.gateway.URL+"/api/v2/search/anime?keyword=b", testToken)
	defer second.Body.Close()
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", second.StatusCode)
	}

	var apiErr apiError
	if err := json.NewDecoder(second.Body).Decode(&apiErr); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if apiErr.ErrorCode != "BUDGET_EXHAUSTED" {
		t.Fatalf("errorCode = %q, want BUDGET_EXHAUSTED", apiErr.ErrorCode)
	}
}

func TestUnknownRoute(t *testing.T) {
	env := startTestGateway(t, func(c *config) { c.proxyAll = false })

	resp := mustGet(t, env.gateway.URL+"/api/v2/nope", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestNonAPIPathNotFound(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/v1/nope", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if calls := env.state.calls.Load(); calls != 0 {
		t.Fatalf("upstream calls = %d, want 0", calls)
	}
}

func TestInvalidEpisodeID(t *testing.T) {
	env := startTestGateway(t, func(c *config) { c.proxyAll = false })

	resp := mustGet(t, env.gateway.URL+"/api/v2/comment/abc", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestGenericPassthrough(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/api/v2/search/tag?tags=rock", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Proxy-Cache"); got != "BYPASS" {
		t.Fatalf("X-Proxy-Cache = %q, want BYPASS", got)
	}
	path, rawQuery, _ := env.state.lastRequest()
	if path != "/api/v2/search/tag" || rawQuery != "tags=rock" {
		t.Fatalf("upstream got path=%q query=%q", path, rawQuery)
	}
}

func TestGenericWritesDisabled(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustPost(t, env.gateway.URL+"/api/v2/login", testToken, `{"userName":"a","password":"b"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	var apiErr apiError
	if err := json.NewDecoder(resp.Body).Decode(&apiErr); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if apiErr.ErrorCode != "WRITES_DISABLED" {
		t.Fatalf("errorCode = %q, want WRITES_DISABLED", apiErr.ErrorCode)
	}
	if calls := env.state.calls.Load(); calls != 0 {
		t.Fatalf("upstream calls = %d, want 0", calls)
	}
}

func TestGenericWritesEnabledForwardJWT(t *testing.T) {
	env := startTestGateway(t, func(c *config) { c.proxyWrites = true })

	req, err := http.NewRequest(http.MethodPost, env.gateway.URL+"/api/v2/login", strings.NewReader(`{"userName":"a","password":"b"}`))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-Proxy-Token", testToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer user-jwt")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	path, _, auth := env.state.lastRequest()
	if path != "/api/v2/login" {
		t.Fatalf("upstream path = %q, want /api/v2/login", path)
	}
	if auth != "Bearer user-jwt" {
		t.Fatalf("upstream Authorization = %q, want Bearer user-jwt", auth)
	}
}

func TestGenericPathTraversalRejected(t *testing.T) {
	env := startTestGateway(t, nil)

	resp := mustGet(t, env.gateway.URL+"/api/v2/../v1/login", testToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if calls := env.state.calls.Load(); calls != 0 {
		t.Fatalf("upstream calls = %d, want 0", calls)
	}
}

func mustGet(t *testing.T, target, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("X-Proxy-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	return resp
}

func mustGetNoRedirect(t *testing.T, target, token string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("X-Proxy-Token", token)
	}
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	return resp
}

func mustPost(t *testing.T, target, token, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Proxy-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	return resp
}

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(b)
}
