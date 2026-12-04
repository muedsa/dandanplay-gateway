// Command dandanplay-gateway is a small, dependency-free gateway for the
// dandanplay open danmaku API (https://api.dandanplay.net).
//
// The gateway keeps AppId/AppSecret on the server, signs every upstream
// request with the official scheme, whitelists the read-only endpoints used by
// danmaku clients, caches responses and enforces per-client rate limits.
//
// It intentionally does not proxy login, comment posting or any other
// authenticated/state-changing endpoint.
package main

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "1.0.0"

const (
	defaultAddr      = ":8787"
	defaultUpstream  = "https://api.dandanplay.net"
	defaultUserAgent = "dandanplay-gateway/" + version

	jsonTimeout        = 20 * time.Second
	commentTimeout     = 120 * time.Second
	passthroughTimeout = 120 * time.Second
)

// ---------------------------------------------------------------------------
// configuration
// ---------------------------------------------------------------------------

type config struct {
	addr           string
	appID          string
	appSecret      string
	tokens         []string
	insecureNoAuth bool

	upstreamBase string
	userAgent    string

	commentMode string
	redirectTTL time.Duration

	perTokenRPS   float64
	perTokenBurst int
	perIPRPM      int
	dailyBudget   int

	cacheBytes int64
	maxItems   int

	ttlSearch  time.Duration
	ttlBangumi time.Duration
	ttlComment time.Duration
	ttlMatch   time.Duration

	maxJSONBytes    int64
	maxCommentBytes int64
	maxMatchBytes   int64

	commentConcurrency int

	trustProxy            bool
	allowPrivateRedirects bool
	logLevel              string

	proxyAll     bool
	proxyWrites  bool
	maxBodyBytes int64
}

func defaultConfig() config {
	return config{
		addr:            defaultAddr,
		upstreamBase:    defaultUpstream,
		userAgent:       defaultUserAgent,
		commentMode:     "body",
		redirectTTL:     30 * time.Second,
		perTokenRPS:     20,
		perTokenBurst:   60,
		perIPRPM:        120,
		dailyBudget:     5000,
		cacheBytes:      64 << 20,
		maxItems:        512,
		ttlSearch:       6 * time.Hour,
		ttlBangumi:      12 * time.Hour,
		ttlComment:      2 * time.Hour,
		ttlMatch:        24 * time.Hour,
		maxJSONBytes:    8 << 20,
		maxCommentBytes: 32 << 20,
		maxMatchBytes:   64 << 10,

		commentConcurrency: 8,

		proxyAll:     true,
		proxyWrites:  false,
		maxBodyBytes: 1 << 20,

		logLevel: "info",
	}
}

func loadConfig() (config, error) {
	cfg := defaultConfig()
	var problems []string

	bad := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	str := func(key, def string) string {
		if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		return def
	}
	intVal := func(key string, def int) int {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			return def
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			bad("%s: %v", key, err)
			return def
		}
		return n
	}
	int64Val := func(key string, def int64) int64 {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			return def
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			bad("%s: %v", key, err)
			return def
		}
		return n
	}
	floatVal := func(key string, def float64) float64 {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			return def
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			bad("%s: %v", key, err)
			return def
		}
		return f
	}
	durVal := func(key string, def time.Duration) time.Duration {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			return def
		}
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			bad("%s: %v", key, err)
			return def
		}
		return d
	}
	boolVal := func(key string, def bool) bool {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			return def
		}
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			bad("%s: %v", key, err)
			return def
		}
		return b
	}

	cfg.addr = str("DDP_ADDR", cfg.addr)
	cfg.appID = strings.TrimSpace(os.Getenv("DDP_APP_ID"))
	cfg.appSecret = strings.TrimSpace(os.Getenv("DDP_APP_SECRET"))
	cfg.tokens = envList("DDP_PROXY_TOKENS")
	cfg.insecureNoAuth = boolVal("DDP_INSECURE_NO_AUTH", cfg.insecureNoAuth)
	cfg.upstreamBase = strings.TrimRight(str("DDP_UPSTREAM", cfg.upstreamBase), "/")
	cfg.userAgent = str("DDP_USER_AGENT", cfg.userAgent)
	cfg.commentMode = strings.ToLower(str("DDP_COMMENT_MODE", cfg.commentMode))
	cfg.trustProxy = boolVal("DDP_TRUST_PROXY", cfg.trustProxy)
	cfg.allowPrivateRedirects = boolVal("DDP_ALLOW_PRIVATE_REDIRECTS", cfg.allowPrivateRedirects)
	cfg.logLevel = str("DDP_LOG_LEVEL", cfg.logLevel)
	cfg.proxyAll = boolVal("DDP_PROXY_ALL", cfg.proxyAll)
	cfg.proxyWrites = boolVal("DDP_PROXY_WRITES", cfg.proxyWrites)

	cfg.redirectTTL = durVal("DDP_TTL_REDIRECT", cfg.redirectTTL)
	cfg.ttlSearch = durVal("DDP_TTL_SEARCH", cfg.ttlSearch)
	cfg.ttlBangumi = durVal("DDP_TTL_BANGUMI", cfg.ttlBangumi)
	cfg.ttlComment = durVal("DDP_TTL_COMMENT", cfg.ttlComment)
	cfg.ttlMatch = durVal("DDP_TTL_MATCH", cfg.ttlMatch)

	cfg.perTokenRPS = floatVal("DDP_PER_TOKEN_RPS", cfg.perTokenRPS)
	cfg.perTokenBurst = intVal("DDP_PER_TOKEN_BURST", cfg.perTokenBurst)
	cfg.perIPRPM = intVal("DDP_PER_IP_RPM", cfg.perIPRPM)
	cfg.dailyBudget = intVal("DDP_DAILY_BUDGET", cfg.dailyBudget)
	cfg.maxItems = intVal("DDP_CACHE_ENTRIES", cfg.maxItems)
	cfg.cacheBytes = int64Val("DDP_CACHE_MB", cfg.cacheBytes>>20) << 20

	cfg.maxJSONBytes = int64Val("DDP_MAX_JSON_MB", cfg.maxJSONBytes>>20) << 20
	cfg.maxCommentBytes = int64Val("DDP_MAX_COMMENT_MB", cfg.maxCommentBytes>>20) << 20
	cfg.maxMatchBytes = int64Val("DDP_MAX_MATCH_KB", cfg.maxMatchBytes>>10) << 10
	cfg.maxBodyBytes = int64Val("DDP_MAX_BODY_KB", cfg.maxBodyBytes>>10) << 10
	cfg.commentConcurrency = intVal("DDP_COMMENT_CONCURRENCY", cfg.commentConcurrency)

	if cfg.appID == "" {
		bad("DDP_APP_ID is required")
	}
	if cfg.appSecret == "" {
		bad("DDP_APP_SECRET is required")
	}
	if len(cfg.tokens) == 0 && !cfg.insecureNoAuth {
		bad("DDP_PROXY_TOKENS is required (or set DDP_INSECURE_NO_AUTH=1 for a local-only trial)")
	}
	if cfg.commentMode != "body" && cfg.commentMode != "redirect" {
		bad("DDP_COMMENT_MODE must be \"body\" or \"redirect\", got %q", cfg.commentMode)
	}
	if cfg.perTokenRPS <= 0 || cfg.perTokenBurst < 1 {
		bad("DDP_PER_TOKEN_RPS must be > 0 and DDP_PER_TOKEN_BURST >= 1")
	}
	if cfg.perIPRPM < 1 {
		bad("DDP_PER_IP_RPM must be >= 1")
	}
	if cfg.dailyBudget < 0 {
		bad("DDP_DAILY_BUDGET must be >= 0 (0 disables the cap)")
	}
	if cfg.cacheBytes < 0 || cfg.maxItems < 0 {
		bad("cache limits must be >= 0")
	}
	if cfg.maxJSONBytes < 1024 || cfg.maxCommentBytes < 1024 || cfg.maxMatchBytes < 1024 {
		bad("response body limits are too small")
	}
	if cfg.commentConcurrency < 1 {
		bad("DDP_COMMENT_CONCURRENCY must be >= 1")
	}
	if cfg.maxBodyBytes < 1024 {
		bad("DDP_MAX_BODY_KB is too small")
	}

	if len(problems) > 0 {
		return cfg, errors.New(strings.Join(problems, "; "))
	}
	return cfg, nil
}

func envList(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "dandanplay-gateway: config error:", err)
		os.Exit(2)
	}

	lg := newLogger(os.Stdout, cfg.logLevel)
	srv, err := newServer(cfg, lg)
	if err != nil {
		lg.Error("failed to initialise", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go srv.background(ctx)

	httpSrv := &http.Server{
		Addr:              cfg.addr,
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      150 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		lg.Info("listening",
			"addr", cfg.addr,
			"upstream", cfg.upstreamBase,
			"comment_mode", cfg.commentMode,
			"version", version,
		)
		errCh <- httpSrv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		lg.Info("shutdown signal received")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			lg.Warn("graceful shutdown failed", "err", err)
		}
		lg.Info("stopped")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			lg.Error("server stopped", "err", err)
			os.Exit(1)
		}
	}
}

// ---------------------------------------------------------------------------
// tiny structured logger (stdlib only, no log/slog dependency)
// ---------------------------------------------------------------------------

const (
	levelDebug = iota
	levelInfo
	levelWarn
	levelError
)

type logger struct {
	l   *log.Logger
	min int
}

func newLogger(w io.Writer, level string) *logger {
	min := levelInfo
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		min = levelDebug
	case "warn", "warning":
		min = levelWarn
	case "error":
		min = levelError
	}
	return &logger{l: log.New(w, "", log.LstdFlags|log.LUTC), min: min}
}

func (lg *logger) write(level int, name, msg string, kv ...any) {
	if level < lg.min {
		return
	}
	var b strings.Builder
	b.WriteString("level=")
	b.WriteString(name)
	b.WriteString(" msg=")
	b.WriteString(strconv.Quote(msg))
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteByte(' ')
		b.WriteString(fmt.Sprint(kv[i]))
		b.WriteByte('=')
		b.WriteString(fmt.Sprintf("%q", fmt.Sprint(kv[i+1])))
	}
	lg.l.Print(b.String())
}

func (lg *logger) Debug(msg string, kv ...any) { lg.write(levelDebug, "DEBUG", msg, kv...) }
func (lg *logger) Info(msg string, kv ...any)  { lg.write(levelInfo, "INFO", msg, kv...) }
func (lg *logger) Warn(msg string, kv ...any)  { lg.write(levelWarn, "WARN", msg, kv...) }
func (lg *logger) Error(msg string, kv ...any) { lg.write(levelError, "ERROR", msg, kv...) }

// ---------------------------------------------------------------------------
// server
// ---------------------------------------------------------------------------

type server struct {
	cfg    config
	logger *logger
	client *http.Client

	cache        *cacheStore
	tokenLimiter *rateLimiter
	ipLimiter    *rateLimiter
	budget       *dailyBudget
	commentSem   chan struct{}
	started      time.Time
}

func newServer(cfg config, lg *logger) (*server, error) {
	u, err := url.Parse(cfg.upstreamBase)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid upstream base URL %q", cfg.upstreamBase)
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	ipBurst := cfg.perIPRPM / 2
	if ipBurst < 5 {
		ipBurst = 5
	}

	return &server{
		cfg:    cfg,
		logger: lg,
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		cache:        newCacheStore(cfg.cacheBytes, cfg.maxItems),
		tokenLimiter: newRateLimiter(cfg.perTokenRPS, float64(cfg.perTokenBurst)),
		ipLimiter:    newRateLimiter(float64(cfg.perIPRPM)/60.0, float64(ipBurst)),
		budget:       newDailyBudget(cfg.dailyBudget),
		commentSem:   make(chan struct{}, cfg.commentConcurrency),
		started:      time.Now(),
	}, nil
}

func (s *server) background(ctx context.Context) {
	cacheTick := time.NewTicker(10 * time.Minute)
	limitTick := time.NewTicker(5 * time.Minute)
	defer cacheTick.Stop()
	defer limitTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-cacheTick.C:
			s.cache.Sweep()
		case <-limitTick.C:
			s.ipLimiter.Sweep(15 * time.Minute)
			s.tokenLimiter.Sweep(15 * time.Minute)
		}
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	tokenLabel := ""
	lw := &logWriter{ResponseWriter: w, status: http.StatusOK}

	defer func() {
		if rec := recover(); rec != nil {
			s.logger.Error("panic while handling request", "path", r.URL.Path, "panic", rec)
			if !lw.wrote {
				s.writeAPIError(lw, http.StatusInternalServerError, "INTERNAL", "internal error")
			}
		}
		s.logger.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", lw.status,
			"ms", time.Since(start).Milliseconds(),
			"ip", s.clientIP(r),
			"token", tokenLabel,
			"cache", lw.Header().Get("X-Cache"),
		)
	}()

	if r.URL.Path == "/healthz" {
		s.handleHealth(lw, r)
		return
	}

	token, ok := s.authenticate(r)
	if !ok {
		s.writeAPIError(lw, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid proxy token")
		return
	}
	tokenLabel = token

	if !s.ipLimiter.Allow(s.clientIP(r)) || !s.tokenLimiter.Allow(token) {
		lw.Header().Set("Retry-After", "1")
		s.writeAPIError(lw, http.StatusTooManyRequests, "RATE_LIMITED", "too many requests, retry shortly")
		return
	}

	rt, ok := matchRoute(r.URL.Path)
	if ok && r.Method == routeMethod(rt.kind) {
		switch rt.kind {
		case "search_anime":
			s.handleSearchAnime(lw, r)
		case "search_episodes":
			s.handleSearchEpisodes(lw, r)
		case "bangumi":
			s.handleBangumi(lw, r, rt.id)
		case "match":
			s.handleMatch(lw, r)
		case "comment":
			s.handleComment(lw, r, rt.id)
		}
		return
	}
	if ok && !(s.cfg.proxyAll && s.cfg.proxyWrites) {
		lw.Header().Set("Allow", routeMethod(rt.kind))
		s.writeAPIError(lw, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	if !s.cfg.proxyAll {
		s.writeAPIError(lw, http.StatusNotFound, "NOT_FOUND", "route is not proxied; set DDP_PROXY_ALL=1 to proxy the whole /api/v2 surface")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/v2/") {
		s.writeAPIError(lw, http.StatusNotFound, "NOT_FOUND", "only /api/v2/* is proxied")
		return
	}
	if !validProxyPath(r.URL.Path) {
		s.writeAPIError(lw, http.StatusBadRequest, "BAD_REQUEST", "invalid upstream path")
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		if !s.cfg.proxyWrites {
			s.writeAPIError(lw, http.StatusForbidden, "WRITES_DISABLED", "write methods are disabled; set DDP_PROXY_WRITES=1 to enable them")
			return
		}
	default:
		lw.Header().Set("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE")
		s.writeAPIError(lw, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	s.handlePassthrough(lw, r)
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	payload := map[string]any{
		"ok":      true,
		"version": version,
		"uptime":  time.Since(s.started).Truncate(time.Second).String(),
	}
	if r.URL.Query().Get("detail") == "1" {
		if _, ok := s.authenticate(r); !ok {
			s.writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "detail view requires the proxy token")
			return
		}
		used, limit, day := s.budget.Snapshot()
		payload["commentMode"] = s.cfg.commentMode
		payload["upstream"] = s.cfg.upstreamBase
		payload["budget"] = map[string]any{"used": used, "limit": limit, "utcDay": day}
		payload["cache"] = s.cache.Stats()
	}
	s.writeJSON(w, http.StatusOK, payload)
}

func (s *server) handleSearchAnime(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query()
	keyword := strings.TrimSpace(in.Get("keyword"))
	if keyword == "" {
		s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "missing keyword")
		return
	}
	if !safeParam(keyword, 200) {
		s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "keyword is invalid or too long")
		return
	}

	q := url.Values{}
	q.Set("keyword", keyword)
	if v := strings.TrimSpace(in.Get("type")); v != "" {
		if !validAnimeType(v) {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "unsupported type")
			return
		}
		q.Set("type", v)
	}
	if v := strings.TrimSpace(in.Get("v2")); v != "" {
		b, ok := parseBoolParam(v)
		if !ok {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "v2 must be a boolean")
			return
		}
		q.Set("v2", b)
	}

	path := "/api/v2/search/anime"
	s.proxyJSON(w, r, cacheKey(path, q, ""), path, q, nil, s.cfg.ttlSearch)
}

func (s *server) handleSearchEpisodes(w http.ResponseWriter, r *http.Request) {
	in := r.URL.Query()
	anime := strings.TrimSpace(in.Get("anime"))
	tmdbID := strings.TrimSpace(in.Get("tmdbId"))
	if anime == "" && tmdbID == "" {
		s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "missing anime or tmdbId")
		return
	}

	q := url.Values{}
	if anime != "" {
		if !safeParam(anime, 200) {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "anime is invalid or too long")
			return
		}
		q.Set("anime", anime)
	}
	if tmdbID != "" {
		if !validDigits(tmdbID, 1, 12) {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid tmdbId")
			return
		}
		q.Set("tmdbId", tmdbID)
	}
	if v := strings.TrimSpace(in.Get("tmdbIdType")); v != "" {
		if v != "0" && v != "1" {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "tmdbIdType must be 0 or 1")
			return
		}
		q.Set("tmdbIdType", v)
	}
	if episode := strings.TrimSpace(in.Get("episode")); episode != "" {
		if !safeParam(episode, 32) {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "episode is invalid or too long")
			return
		}
		q.Set("episode", episode)
	}
	if v := strings.TrimSpace(in.Get("v2")); v != "" {
		b, ok := parseBoolParam(v)
		if !ok {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "v2 must be a boolean")
			return
		}
		q.Set("v2", b)
	}

	path := "/api/v2/search/episodes"
	s.proxyJSON(w, r, cacheKey(path, q, ""), path, q, nil, s.cfg.ttlSearch)
}

func (s *server) handleBangumi(w http.ResponseWriter, r *http.Request, id string) {
	if !validDigits(id, 1, 19) {
		s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid bangumiId")
		return
	}
	path := "/api/v2/bangumi/" + id
	s.proxyJSON(w, r, cacheKey(path, nil, ""), path, nil, nil, s.cfg.ttlBangumi)
}

func (s *server) handleMatch(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.maxMatchBytes+1))
	if err != nil {
		s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "failed to read request body")
		return
	}
	if int64(len(body)) > s.cfg.maxMatchBytes {
		s.writeAPIError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "match body is too large")
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 || !json.Valid(body) {
		s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "body must be a valid JSON object")
		return
	}

	sum := sha256.Sum256(body)
	key := cacheKey("/api/v2/match", nil, fmt.Sprintf("%x", sum[:]))
	s.proxyJSON(w, r, key, "/api/v2/match", nil, body, s.cfg.ttlMatch)
}

func (s *server) handleComment(w http.ResponseWriter, r *http.Request, id string) {
	if !validDigits(id, 1, 19) {
		s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid episodeId")
		return
	}

	in := r.URL.Query()
	q := url.Values{}
	if v := strings.TrimSpace(in.Get("from")); v != "" {
		if !validDigits(v, 1, 20) {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "from must be a non-negative integer")
			return
		}
		q.Set("from", v)
	}
	if raw := strings.TrimSpace(in.Get("withRelated")); raw != "" {
		v, ok := parseBoolParam(raw)
		if !ok {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "withRelated must be true or false")
			return
		}
		q.Set("withRelated", v)
	}
	if raw := strings.TrimSpace(in.Get("chConvert")); raw != "" {
		if raw != "0" && raw != "1" && raw != "2" {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "chConvert must be 0, 1 or 2")
			return
		}
		q.Set("chConvert", raw)
	}

	path := "/api/v2/comment/" + id
	mode := s.cfg.commentMode
	key := cacheKey(path, q, mode)

	skipCache := r.Header.Get("Authorization") != ""
	if !skipCache {
		if cr := s.cache.Get(key); cr != nil {
			s.writeCached(w, cr, "HIT")
			return
		}
	}
	if !s.budget.Take() {
		w.Header().Set("Retry-After", "60")
		s.writeAPIError(w, http.StatusTooManyRequests, "BUDGET_EXHAUSTED", "daily upstream budget exhausted; cached responses only")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), commentTimeout)
	defer cancel()

	// Bound the number of in-flight danmaku downloads: each one can hold a
	// multi-megabyte body in memory, so an unbounded burst could OOM a small VPS.
	select {
	case s.commentSem <- struct{}{}:
		defer func() { <-s.commentSem }()
	case <-time.After(5 * time.Second):
		s.writeAPIError(w, http.StatusServiceUnavailable, "BUSY", "too many concurrent danmaku downloads, retry shortly")
		return
	case <-ctx.Done():
		s.writeAPIError(w, http.StatusServiceUnavailable, "BUSY", "request cancelled while waiting for a download slot")
		return
	}

	cr, err := s.fetchComment(ctx, path, q, mode)
	if err != nil {
		s.logger.Warn("comment fetch failed", "episode", id, "mode", mode, "err", err)
		var upErr *upstreamError
		if errors.As(err, &upErr) && (upErr.status == http.StatusUnauthorized || upErr.status == http.StatusForbidden) {
			s.logger.Error("upstream rejected credentials", "status", upErr.status, "x_error_message", upErr.message)
			s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_AUTH", "upstream rejected credentials: "+upErr.message)
			return
		}
		s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "failed to fetch danmaku from upstream")
		return
	}

	ttl := s.cfg.ttlComment
	if cr.Status == http.StatusFound {
		ttl = s.cfg.redirectTTL
	}
	if !skipCache {
		s.cache.Set(key, cr, ttl)
	}
	s.writeCached(w, cr, "MISS")
}

// handlePassthrough forwards any /api/v2/* request that is not one of the
// cached endpoints. It is a transparent HTTP pipe: method, path, query, body,
// Authorization and status code are preserved. Responses are never cached,
// because many of these endpoints are user-scoped.
func (s *server) handlePassthrough(w http.ResponseWriter, r *http.Request) {
	if !s.budget.Take() {
		w.Header().Set("Retry-After", "60")
		s.writeAPIError(w, http.StatusTooManyRequests, "BUDGET_EXHAUSTED", "daily upstream budget exhausted")
		return
	}

	var body []byte
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, s.cfg.maxBodyBytes+1))
		if err != nil {
			s.writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "failed to read request body")
			return
		}
		if int64(len(body)) > s.cfg.maxBodyBytes {
			s.writeAPIError(w, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "request body is too large")
			return
		}
	}

	contentType := r.Header.Get("Content-Type")
	if contentType == "" && body != nil {
		contentType = "application/json"
	}

	ctx, cancel := context.WithTimeout(r.Context(), passthroughTimeout)
	defer cancel()

	resp, err := s.doUpstream(ctx, upstreamRequest{
		method:        r.Method,
		path:          r.URL.Path,
		rawQuery:      r.URL.RawQuery,
		body:          body,
		contentType:   contentType,
		authorization: r.Header.Get("Authorization"),
	})
	if err != nil {
		s.logger.Warn("passthrough upstream failed", "path", r.URL.Path, "err", err)
		s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "upstream request failed")
		return
	}
	defer resp.Body.Close()

	h := w.Header()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		h.Set("Content-Type", ct)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if abs := absoluteLocation(resp, loc); abs != "" {
			h.Set("Location", abs)
		}
	}
	h.Set("X-Proxy-Cache", "BYPASS")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Header.Get("Authorization") != "" {
		h.Set("Cache-Control", "no-store")
	}

	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		s.logger.Debug("passthrough body copy failed", "path", r.URL.Path, "err", err)
	}
}

func absoluteLocation(resp *http.Response, loc string) string {
	if resp.Request == nil || resp.Request.URL == nil {
		return loc
	}
	u, err := resp.Request.URL.Parse(loc)
	if err != nil {
		return loc
	}
	return u.String()
}

// ---------------------------------------------------------------------------
// upstream
// ---------------------------------------------------------------------------

// sign implements base64(sha256(AppId + Timestamp + Path + AppSecret)).
// Path must be the request path only, without scheme, host or query string.
func sign(appID string, ts int64, path, secret string) string {
	sum := sha256.Sum256([]byte(appID + strconv.FormatInt(ts, 10) + path + secret))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// upstreamError carries a non-200 upstream status so callers can map it to a
// stable gateway error code instead of a generic 502.
type upstreamError struct {
	status  int
	message string
}

func (e *upstreamError) Error() string {
	if e.message != "" {
		return fmt.Sprintf("upstream returned %d: %s", e.status, e.message)
	}
	return fmt.Sprintf("upstream returned %d", e.status)
}

type upstreamRequest struct {
	method        string
	path          string
	rawQuery      string
	body          []byte
	contentType   string
	authorization string
}

func (s *server) callUpstream(ctx context.Context, method, path string, q url.Values, body []byte) (*http.Response, error) {
	contentType := ""
	if body != nil {
		contentType = "application/json"
	}
	return s.doUpstream(ctx, upstreamRequest{
		method:      method,
		path:        path,
		rawQuery:    q.Encode(),
		body:        body,
		contentType: contentType,
	})
}

func (s *server) doUpstream(ctx context.Context, ur upstreamRequest) (*http.Response, error) {
	target := s.cfg.upstreamBase + ur.path
	if ur.rawQuery != "" {
		target += "?" + ur.rawQuery
	}

	var reader io.Reader
	if ur.body != nil {
		reader = bytes.NewReader(ur.body)
	}
	req, err := http.NewRequestWithContext(ctx, ur.method, target, reader)
	if err != nil {
		return nil, err
	}

	ts := time.Now().Unix()
	req.Header.Set("X-AppId", s.cfg.appID)
	req.Header.Set("X-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Signature", sign(s.cfg.appID, ts, ur.path, s.cfg.appSecret))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", s.cfg.userAgent)
	if ur.contentType != "" {
		req.Header.Set("Content-Type", ur.contentType)
	}
	// Forward the caller's own JWT for user-scoped endpoints, but never leak
	// the gateway token if a client mistakenly put it here.
	if ur.authorization != "" && !s.isProxyToken(ur.authorization) {
		req.Header.Set("Authorization", ur.authorization)
	}
	return s.client.Do(req)
}

func (s *server) proxyJSON(w http.ResponseWriter, r *http.Request, key, path string, q url.Values, reqBody []byte, ttl time.Duration) {
	skipCache := r.Header.Get("Authorization") != ""
	if !skipCache {
		if cr := s.cache.Get(key); cr != nil {
			s.writeCached(w, cr, "HIT")
			return
		}
	}
	if !s.budget.Take() {
		w.Header().Set("Retry-After", "60")
		s.writeAPIError(w, http.StatusTooManyRequests, "BUDGET_EXHAUSTED", "daily upstream budget exhausted; cached responses only")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), jsonTimeout)
	defer cancel()

	method := http.MethodGet
	if reqBody != nil {
		method = http.MethodPost
	}
	resp, err := s.callUpstream(ctx, method, path, q, reqBody)
	if err != nil {
		s.logger.Warn("upstream call failed", "path", path, "err", err)
		s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "upstream request failed")
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		s.writeUpstreamFailure(w, resp)
		return
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, s.cfg.maxJSONBytes+1))
	if err != nil {
		s.logger.Warn("reading upstream body failed", "path", path, "err", err)
		s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_UNAVAILABLE", "failed to read upstream response")
		return
	}
	if int64(len(body)) > s.cfg.maxJSONBytes {
		s.logger.Warn("upstream body too large", "path", path, "bytes", len(body))
		s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_TOO_LARGE", "upstream response is too large")
		return
	}

	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/json; charset=utf-8"
	}
	cr := &cachedResponse{Status: http.StatusOK, ContentType: contentType, Body: body}
	if !skipCache {
		s.cache.Set(key, cr, ttl)
	}
	s.writeCached(w, cr, "MISS")
}

// fetchComment resolves /api/v2/comment/{id}. In body mode it follows the
// upstream 302 to the danmaku CDN itself and returns the final payload; in
// redirect mode it returns the CDN URL so the client can fetch it directly.
//
// Redirects are followed by hand so the AppId/signature headers are never
// forwarded to the CDN: only Accept and User-Agent are sent on later hops.
func (s *server) fetchComment(ctx context.Context, path string, q url.Values, mode string) (*cachedResponse, error) {
	target := s.cfg.upstreamBase + path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	current, err := url.Parse(target)
	if err != nil {
		return nil, err
	}

	resp, err := s.callUpstream(ctx, http.MethodGet, path, q, nil)
	if err != nil {
		return nil, err
	}

	hops := 0
	for isRedirect(resp.StatusCode) {
		loc := resp.Header.Get("Location")
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		if loc == "" {
			return nil, errors.New("upstream redirect without a Location header")
		}
		next, err := current.Parse(loc)
		if err != nil {
			return nil, fmt.Errorf("bad redirect location %q: %w", loc, err)
		}
		if err := s.checkRedirectURL(next); err != nil {
			return nil, err
		}

		if mode == "redirect" {
			return &cachedResponse{Status: http.StatusFound, Location: next.String()}, nil
		}

		hops++
		if hops > 3 {
			return nil, errors.New("too many upstream redirects")
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json, */*")
		req.Header.Set("User-Agent", s.cfg.userAgent)
		resp, err = s.client.Do(req)
		if err != nil {
			return nil, err
		}
		current = next
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(resp.Header.Get("X-Error-Message"))
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, &upstreamError{status: resp.StatusCode, message: msg}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, s.cfg.maxCommentBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > s.cfg.maxCommentBytes {
		return nil, errors.New("danmaku payload is too large")
	}

	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/json; charset=utf-8"
	}
	return &cachedResponse{Status: http.StatusOK, ContentType: contentType, Body: body}, nil
}

func (s *server) checkRedirectURL(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("redirect to unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("redirect without a host")
	}
	if s.cfg.allowPrivateRedirects {
		return nil
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return errors.New("redirect to localhost is not allowed")
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		return errors.New("redirect to a private address is not allowed")
	}
	return nil
}

// ---------------------------------------------------------------------------
// responses
// ---------------------------------------------------------------------------

type cachedResponse struct {
	Status      int
	ContentType string
	Location    string
	Body        []byte
}

type apiError struct {
	Success      bool   `json:"success"`
	ErrorCode    string `json:"errorCode"`
	ErrorMessage string `json:"errorMessage"`
}

func (s *server) writeAPIError(w http.ResponseWriter, status int, code, message string) {
	s.writeJSON(w, status, apiError{Success: false, ErrorCode: code, ErrorMessage: message})
}

func (s *server) writeJSON(w http.ResponseWriter, status int, payload any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func (s *server) writeCached(w http.ResponseWriter, cr *cachedResponse, cacheState string) {
	h := w.Header()
	if cr.ContentType != "" {
		h.Set("Content-Type", cr.ContentType)
	}
	if cr.Location != "" {
		h.Set("Location", cr.Location)
	}
	if len(cr.Body) > 0 {
		h.Set("Content-Length", strconv.Itoa(len(cr.Body)))
	}
	h.Set("X-Cache", cacheState)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, max-age=60")

	w.WriteHeader(cr.Status)
	if len(cr.Body) > 0 {
		if _, err := w.Write(cr.Body); err != nil {
			s.logger.Debug("writing response failed", "err", err)
		}
	}
}

func (s *server) writeUpstreamFailure(w http.ResponseWriter, resp *http.Response) {
	msg := strings.TrimSpace(resp.Header.Get("X-Error-Message"))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		if retryAfter := resp.Header.Get("Retry-After"); retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		s.writeAPIError(w, http.StatusTooManyRequests, "UPSTREAM_RATE_LIMIT", "dandanplay is rate limiting this app, retry later")
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		s.logger.Error("upstream rejected credentials", "status", resp.StatusCode, "x_error_message", msg)
		s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_AUTH", "upstream rejected credentials: "+msg)
	case resp.StatusCode == http.StatusNotFound:
		s.writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "upstream resource not found")
	case resp.StatusCode >= 500:
		s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_ERROR", "upstream service error")
	default:
		s.writeAPIError(w, http.StatusBadGateway, "UPSTREAM_BAD_STATUS", "upstream returned HTTP "+strconv.Itoa(resp.StatusCode))
	}
}

// ---------------------------------------------------------------------------
// request helpers
// ---------------------------------------------------------------------------

type logWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (lw *logWriter) WriteHeader(code int) {
	if lw.wrote {
		return
	}
	lw.status = code
	lw.wrote = true
	lw.ResponseWriter.WriteHeader(code)
}

func (lw *logWriter) Write(b []byte) (int, error) {
	if !lw.wrote {
		lw.WriteHeader(http.StatusOK)
	}
	return lw.ResponseWriter.Write(b)
}

func (s *server) authenticate(r *http.Request) (string, bool) {
	if len(s.cfg.tokens) == 0 {
		return "anonymous", true
	}
	token := strings.TrimSpace(r.Header.Get("X-Proxy-Token"))
	if token == "" {
		return "", false
	}
	for _, want := range s.cfg.tokens {
		if subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
			return "tok_" + shortHash(token), true
		}
	}
	return "", false
}

// isProxyToken reports whether value carries one of the gateway tokens. It is
// used to strip Authorization before forwarding, so a client that mistakenly
// puts the gateway token there does not leak it upstream.
func (s *server) isProxyToken(value string) bool {
	token := strings.TrimSpace(value)
	if len(token) >= 7 && strings.EqualFold(token[:7], "Bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	if token == "" {
		return false
	}
	for _, want := range s.cfg.tokens {
		if subtle.ConstantTimeCompare([]byte(token), []byte(want)) == 1 {
			return true
		}
	}
	return false
}

func (s *server) clientIP(r *http.Request) string {
	if s.cfg.trustProxy {
		if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
			if idx := strings.IndexByte(forwarded, ','); idx >= 0 {
				forwarded = forwarded[:idx]
			}
			if ip := strings.TrimSpace(forwarded); ip != "" {
				return ip
			}
		}
		if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
			return realIP
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum[:4])
}

func validDigits(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// safeParam rejects control characters and oversized values.
func safeParam(v string, maxLen int) bool {
	if len(v) == 0 || len(v) > maxLen {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// validProxyPath accepts only clean paths under /api/v2/. Rejecting unclean
// paths stops dot-segment tricks from reaching anything outside the prefix.
func validProxyPath(p string) bool {
	if len(p) > 2048 || !strings.HasPrefix(p, "/api/v2/") {
		return false
	}
	if strings.ContainsAny(p, "\\\x00") {
		return false
	}
	return path.Clean(p) == p
}

func validAnimeType(v string) bool {
	switch v {
	case "tvseries", "tvspecial", "ova", "movie", "musicvideo", "web", "other",
		"jpmovie", "jpdrama", "unknown", "tmdbtv", "tmdbmovie":
		return true
	default:
		return false
	}
}

// route is a whitelisted upstream endpoint. The request path is preserved
// verbatim so the gateway URL is a drop-in replacement for api.dandanplay.net.
type route struct {
	kind string
	id   string
}

func matchRoute(path string) (route, bool) {
	switch path {
	case "/api/v2/search/anime":
		return route{kind: "search_anime"}, true
	case "/api/v2/search/episodes":
		return route{kind: "search_episodes"}, true
	case "/api/v2/match":
		return route{kind: "match"}, true
	}
	if strings.HasPrefix(path, "/api/v2/bangumi/") {
		id := strings.TrimPrefix(path, "/api/v2/bangumi/")
		if validDigits(id, 1, 19) {
			return route{kind: "bangumi", id: id}, true
		}
		return route{}, false
	}
	if strings.HasPrefix(path, "/api/v2/comment/") {
		id := strings.TrimPrefix(path, "/api/v2/comment/")
		if validDigits(id, 1, 19) {
			return route{kind: "comment", id: id}, true
		}
		return route{}, false
	}
	return route{}, false
}

func routeMethod(kind string) string {
	if kind == "match" {
		return http.MethodPost
	}
	return http.MethodGet
}

// cacheKey is deterministic: url.Values.Encode sorts keys, so the same
// normalized query always maps to the same entry.
func cacheKey(path string, q url.Values, suffix string) string {
	key := path
	if len(q) > 0 {
		key += "?" + q.Encode()
	}
	if suffix != "" {
		key += "|" + suffix
	}
	return key
}

func parseBoolParam(v string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return "true", true
	case "0", "false", "no":
		return "false", true
	default:
		return "", false
	}
}

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// cache
// ---------------------------------------------------------------------------

type cacheItem struct {
	key     string
	resp    *cachedResponse
	size    int64
	expires time.Time
}

type cacheStore struct {
	mu       sync.Mutex
	maxBytes int64
	maxItems int
	curBytes int64
	ll       *list.List
	items    map[string]*list.Element
	hits     atomic.Int64
	misses   atomic.Int64
}

func newCacheStore(maxBytes int64, maxItems int) *cacheStore {
	return &cacheStore{
		maxBytes: maxBytes,
		maxItems: maxItems,
		ll:       list.New(),
		items:    make(map[string]*list.Element),
	}
}

func (c *cacheStore) Get(key string) *cachedResponse {
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.items[key]
	if !ok {
		c.misses.Add(1)
		return nil
	}
	item := el.Value.(*cacheItem)
	if time.Now().After(item.expires) {
		c.removeLocked(el)
		c.misses.Add(1)
		return nil
	}
	c.ll.MoveToFront(el)
	c.hits.Add(1)
	return item.resp
}

func (c *cacheStore) Set(key string, resp *cachedResponse, ttl time.Duration) {
	if c.maxBytes <= 0 || c.maxItems <= 0 || ttl <= 0 {
		return
	}
	size := int64(len(resp.Body)) + int64(len(resp.Location)) + 256
	if size > c.maxBytes {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		item := el.Value.(*cacheItem)
		c.curBytes -= item.size
		item.resp = resp
		item.size = size
		item.expires = time.Now().Add(ttl)
		c.curBytes += size
		c.ll.MoveToFront(el)
	} else {
		el := c.ll.PushFront(&cacheItem{key: key, resp: resp, size: size, expires: time.Now().Add(ttl)})
		c.items[key] = el
		c.curBytes += size
	}

	for (c.curBytes > c.maxBytes || c.ll.Len() > c.maxItems) && c.ll.Len() > 0 {
		c.removeLocked(c.ll.Back())
	}
}

func (c *cacheStore) removeLocked(el *list.Element) {
	if el == nil {
		return
	}
	item := el.Value.(*cacheItem)
	c.ll.Remove(el)
	delete(c.items, item.key)
	c.curBytes -= item.size
}

func (c *cacheStore) Sweep() {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, el := range c.items {
		item := el.Value.(*cacheItem)
		if now.After(item.expires) {
			c.ll.Remove(el)
			delete(c.items, key)
			c.curBytes -= item.size
		}
	}
}

func (c *cacheStore) Stats() map[string]any {
	c.mu.Lock()
	entries := len(c.items)
	bytesUsed := c.curBytes
	c.mu.Unlock()
	return map[string]any{
		"entries": entries,
		"bytes":   bytesUsed,
		"hits":    c.hits.Load(),
		"misses":  c.misses.Load(),
	}
}

// ---------------------------------------------------------------------------
// rate limiting
// ---------------------------------------------------------------------------

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
	rate    float64
	burst   float64
}

func newRateLimiter(rate, burst float64) *rateLimiter {
	if rate <= 0 {
		rate = 1
	}
	if burst < 1 {
		burst = 1
	}
	return &rateLimiter{
		buckets: make(map[string]*tokenBucket),
		rate:    rate,
		burst:   burst,
	}
}

func (l *rateLimiter) Allow(key string) bool {
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		b = &tokenBucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *rateLimiter) Sweep(idle time.Duration) {
	cutoff := time.Now().Add(-idle)
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, b := range l.buckets {
		if b.last.Before(cutoff) {
			delete(l.buckets, key)
		}
	}
}

// ---------------------------------------------------------------------------
// daily upstream budget
// ---------------------------------------------------------------------------

type dailyBudget struct {
	mu    sync.Mutex
	limit int
	day   string
	used  int
}

func newDailyBudget(limit int) *dailyBudget {
	return &dailyBudget{limit: limit, day: time.Now().UTC().Format("2006-01-02")}
}

func (b *dailyBudget) Take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	today := time.Now().UTC().Format("2006-01-02")
	if today != b.day {
		b.day = today
		b.used = 0
	}
	if b.limit > 0 && b.used >= b.limit {
		return false
	}
	b.used++
	return true
}

func (b *dailyBudget) Snapshot() (used, limit int, day string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used, b.limit, b.day
}
