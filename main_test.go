package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func mustPrefix(t *testing.T, s string) *netip.Prefix {
	t.Helper()
	p, err := parsePrefix(s)
	if err != nil {
		t.Fatalf("parsePrefix(%q): %v", s, err)
	}
	return &p
}

// apiErrorCode consumes the response body, so callers must not read it again.
func apiErrorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	var payload apiError
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	return payload.ErrorCode
}

func mustGetHeaders(t *testing.T, target, token string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if token != "" {
		req.Header.Set("X-Proxy-Token", token)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	return resp
}

func TestClientPrefixNormalisation(t *testing.T) {
	cases := []struct {
		in   string
		bits int
		want string
	}{
		{"203.0.113.7", 64, "203.0.113.7/32"},
		{"::ffff:203.0.113.7", 64, "203.0.113.7/32"},
		{"2001:db8:abcd:1234::1", 64, "2001:db8:abcd:1234::/64"},
		{"2001:db8:abcd:1234::1", 48, "2001:db8:abcd::/48"},
		{"2001:db8:abcd:1234::1", 128, "2001:db8:abcd:1234::1/128"},
		{"2001:db8:abcd:1234::1", 0, "2001:db8:abcd:1234::/64"},
	}

	for _, tc := range cases {
		addr, err := netip.ParseAddr(tc.in)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", tc.in, err)
		}
		if got := clientPrefix(addr, tc.bits).String(); got != tc.want {
			t.Errorf("clientPrefix(%q, %d) = %q, want %q", tc.in, tc.bits, got, tc.want)
		}
	}
}

func TestStaticDenylistBlocksEverything(t *testing.T) {
	env := startTestGateway(t, func(c *config) {
		c.ipDenylist = []*netip.Prefix{mustPrefix(t, "127.0.0.1/32")}
	})

	resp := mustGet(t, env.gateway.URL+"/healthz", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if code := apiErrorCode(t, resp); code != "FORBIDDEN" {
		t.Fatalf("errorCode = %q, want FORBIDDEN", code)
	}
}

func TestAutoBanAfterRepeatedRateLimits(t *testing.T) {
	env := startTestGateway(t, func(c *config) {
		c.perIPRPM = 1 // the token bucket clamps to a burst of 5
		c.ipBanAfter = 3
		c.ipBanAuthAfter = 0
		c.ipBanBase = time.Minute
		c.ipBanPrivate = true // the test client is loopback
	})

	banned := false
	for i := 0; i < 15 && !banned; i++ {
		resp := mustGet(t, fmt.Sprintf("%s/api/v2/search/anime?keyword=k%d", env.gateway.URL, i), testToken)
		status := resp.StatusCode
		code := ""
		if status != http.StatusOK {
			code = apiErrorCode(t, resp)
		}
		resp.Body.Close()

		switch status {
		case http.StatusForbidden:
			if code != "IP_BANNED" {
				t.Fatalf("403 errorCode = %q, want IP_BANNED", code)
			}
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("banned response is missing Retry-After")
			}
			banned = true
		case http.StatusOK, http.StatusTooManyRequests:
		default:
			t.Fatalf("request %d: unexpected status %d", i, status)
		}
	}

	if !banned {
		t.Fatal("address was never banned despite repeatedly exhausting a 5-token bucket")
	}
}

func TestInvalidPathBansImmediately(t *testing.T) {
	env := startTestGateway(t, func(c *config) {
		c.ipBanPrivate = true // the test client is loopback
	})

	// Unclean paths under /api/v2/ are a traversal probe, not user traffic.
	probe := mustGet(t, env.gateway.URL+"/api/v2/../v1/login", testToken)
	probe.Body.Close()
	if probe.StatusCode != http.StatusBadRequest {
		t.Fatalf("probe status = %d, want 400", probe.StatusCode)
	}

	next := mustGet(t, env.gateway.URL+"/api/v2/search/anime?keyword=a", testToken)
	status := next.StatusCode
	code := ""
	if status != http.StatusOK {
		code = apiErrorCode(t, next)
	}
	next.Body.Close()

	if status != http.StatusForbidden {
		t.Fatalf("status after traversal probe = %d, want 403", status)
	}
	if code != "IP_BANNED" {
		t.Fatalf("errorCode = %q, want IP_BANNED", code)
	}
}

func TestForwardedForIgnoredFromUntrustedPeer(t *testing.T) {
	env := startTestGateway(t, func(c *config) {
		c.trustProxy = true
		// The test client dials from 127.0.0.1, which is deliberately not in
		// this list, so X-Forwarded-For must be ignored.
		c.trustedProxyNets = []*netip.Prefix{mustPrefix(t, "10.0.0.0/8")}
		c.perIPRPM = 1
		c.ipBanAfter = 2
		c.ipBanAuthAfter = 0
		c.ipBanBase = time.Minute
		c.ipBanPrivate = true // the test client is loopback
	})

	banned := false
	for i := 0; i < 20 && !banned; i++ {
		resp := mustGetHeaders(t,
			fmt.Sprintf("%s/api/v2/search/anime?keyword=x%d", env.gateway.URL, i), testToken,
			map[string]string{"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", i)})
		status := resp.StatusCode
		code := ""
		if status != http.StatusOK {
			code = apiErrorCode(t, resp)
		}
		resp.Body.Close()

		switch status {
		case http.StatusForbidden:
			if code != "IP_BANNED" {
				t.Fatalf("errorCode = %q, want IP_BANNED", code)
			}
			banned = true
		case http.StatusOK, http.StatusTooManyRequests:
		default:
			t.Fatalf("request %d: unexpected status %d", i, status)
		}
	}

	if !banned {
		t.Fatal("a spoofed X-Forwarded-For let the caller rotate out of its ban; the header must be ignored for an untrusted peer")
	}
}

func TestForwardedForHonouredFromTrustedPeer(t *testing.T) {
	env := startTestGateway(t, func(c *config) {
		c.trustProxy = true
		c.trustedProxyNets = []*netip.Prefix{mustPrefix(t, "127.0.0.0/8")}
		c.perIPRPM = 1
		c.ipBanAfter = 1
		c.ipBanAuthAfter = 0
		c.ipBanBase = time.Minute
		c.ipBanPrivate = true // keep the rail out of the way so this tests XFF routing
	})

	for i := 0; i < 10; i++ {
		resp := mustGetHeaders(t,
			fmt.Sprintf("%s/api/v2/search/anime?keyword=y%d", env.gateway.URL, i), testToken,
			map[string]string{"X-Forwarded-For": fmt.Sprintf("203.0.113.%d", i)})
		status := resp.StatusCode
		code := ""
		if status != http.StatusOK {
			code = apiErrorCode(t, resp)
		}
		resp.Body.Close()

		if status == http.StatusForbidden {
			t.Fatalf("request %d: distinct forwarded addresses must not share a ban (%s)", i, code)
		}
	}
}

func TestBanEscalatesOnRepeatOffence(t *testing.T) {
	store := newBanStore(config{
		ipBanEnabled:   true,
		ipBanWindow:    time.Minute,
		ipBanAfter:     1,
		ipBanAuthAfter: 0,
		ipBanBase:      10 * time.Minute,
		ipBanMax:       time.Hour,
		ipBanEntries:   16,
	})

	const key = "203.0.113.9/32"

	store.NoteRateLimited(key)
	first, ok := store.Banned(key)
	if !ok {
		t.Fatal("first offence did not produce a ban")
	}
	firstTTL := time.Until(first)

	// Simulate the ban expiring and the same prefix coming straight back.
	store.mu.Lock()
	store.states[key].bannedUntil = time.Now().Add(-time.Second)
	store.states[key].windowStart = time.Now().Add(-time.Second)
	store.mu.Unlock()

	store.NoteRateLimited(key)
	second, ok := store.Banned(key)
	if !ok {
		t.Fatal("second offence did not produce a ban")
	}
	if secondTTL := time.Until(second); secondTTL <= firstTTL {
		t.Fatalf("repeat offence did not escalate: first=%s second=%s", firstTTL, secondTTL)
	}
	if third := time.Until(second); third > time.Hour {
		t.Fatalf("ban %s exceeds DDP_IP_BAN_MAX", third)
	}
}

// A broken reverse proxy collapses every client into one loopback address.
// Banning that would take the whole service down, so the store must refuse and
// leave the caller on rate limiting only.
func TestLoopbackIsNeverBannedByDefault(t *testing.T) {
	env := startTestGateway(t, func(c *config) {
		c.perIPRPM = 1
		c.ipBanAfter = 2
		c.ipBanAuthAfter = 0
		c.ipBanBase = time.Minute
	})

	for i := 0; i < 12; i++ {
		resp := mustGet(t, fmt.Sprintf("%s/api/v2/search/anime?keyword=z%d", env.gateway.URL, i), testToken)
		status := resp.StatusCode
		code := ""
		if status != http.StatusOK {
			code = apiErrorCode(t, resp)
		}
		resp.Body.Close()

		if status != http.StatusOK && status != http.StatusTooManyRequests {
			t.Fatalf("request %d: status %d (%s); loopback must never be banned", i, status, code)
		}
	}
}

// syncBuffer lets the handler goroutine write while the test goroutine reads.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestUpstreamErrDropsURLQuery(t *testing.T) {
	cause := errors.New("dial tcp 127.0.0.1:1: connect: connection refused")
	wrapped := &url.Error{
		Op:  "Get",
		URL: "https://api.example.test/api/v2/search/episodes?anime=secret-keyword",
		Err: cause,
	}

	got := upstreamErr(wrapped)
	if strings.Contains(got.Error(), "secret-keyword") {
		t.Fatalf("upstream error still carries the query string: %v", got)
	}
	if !strings.Contains(got.Error(), "connection refused") {
		t.Fatalf("upstream error lost the underlying cause: %v", got)
	}
	if plain := upstreamErr(cause); plain != cause {
		t.Fatalf("non-url errors must pass through unchanged, got %v", plain)
	}
}

// Search terms are user content. A transport failure used to log the whole
// upstream URL, query string included, so the keyword ended up in journald.
func TestUpstreamFailureLogOmitsQuery(t *testing.T) {
	var logs syncBuffer

	cfg := testConfig("http://127.0.0.1:1") // nothing listens here
	srv, err := newServer(cfg, newLogger(&logs, "debug"))
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	gateway := httptest.NewServer(srv)
	defer gateway.Close()

	resp := mustGet(t, gateway.URL+"/api/v2/search/episodes?anime=secret-keyword&episode=12", testToken)
	status := resp.StatusCode
	resp.Body.Close()
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", status)
	}

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "upstream call failed") {
		if time.Now().After(deadline) {
			t.Fatalf("expected an upstream failure log line, got:\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	if out := logs.String(); strings.Contains(out, "secret-keyword") {
		t.Fatalf("log leaked the query string:\n%s", out)
	}
}
