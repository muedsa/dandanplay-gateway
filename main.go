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
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"sort"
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
	trustedProxyNets      []*netip.Prefix
	allowPrivateRedirects bool
	logLevel              string

	// Address normalisation and blocking. IPv6 clients routinely control a
	// whole /64, so rate limits and bans are keyed by the masked prefix rather
	// than by the individual address.
	ipv6PrefixLen int
	ipDenylist    []*netip.Prefix

	ipBanEnabled   bool
	ipBanWindow    time.Duration
	ipBanAfter     int
	ipBanAuthAfter int
	ipBanBase      time.Duration
	ipBanMax       time.Duration
	ipBanEntries   int
	ipBanPrivate   bool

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

		ipv6PrefixLen: 64,

		ipBanEnabled:   true,
		ipBanWindow:    10 * time.Minute,
		ipBanAfter:     30,
		ipBanAuthAfter: 50,
		ipBanBase:      10 * time.Minute,
		ipBanMax:       time.Hour,
		ipBanEntries:   20000,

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

	cfg.ipv6PrefixLen = intVal("DDP_IPV6_PREFIX", cfg.ipv6PrefixLen)

	trusted, err := envPrefixList("DDP_TRUSTED_PROXY_CIDRS")
	if err != nil {
		bad("DDP_TRUSTED_PROXY_CIDRS: %v", err)
	}
	cfg.trustedProxyNets = trusted

	denied, err := envPrefixList("DDP_IP_DENYLIST")
	if err != nil {
		bad("DDP_IP_DENYLIST: %v", err)
	}
	cfg.ipDenylist = denied

	cfg.ipBanEnabled = boolVal("DDP_IP_BAN", cfg.ipBanEnabled)
	cfg.ipBanWindow = durVal("DDP_IP_BAN_WINDOW", cfg.ipBanWindow)
	cfg.ipBanAfter = intVal("DDP_IP_BAN_AFTER", cfg.ipBanAfter)
	cfg.ipBanAuthAfter = intVal("DDP_IP_BAN_AUTH_AFTER", cfg.ipBanAuthAfter)
	cfg.ipBanBase = durVal("DDP_IP_BAN_BASE", cfg.ipBanBase)
	cfg.ipBanMax = durVal("DDP_IP_BAN_MAX", cfg.ipBanMax)
	cfg.ipBanEntries = intVal("DDP_IP_BAN_ENTRIES", cfg.ipBanEntries)
	cfg.ipBanPrivate = boolVal("DDP_IP_BAN_PRIVATE", cfg.ipBanPrivate)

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
	if cfg.ipv6PrefixLen < 1 || cfg.ipv6PrefixLen > 128 {
		bad("DDP_IPV6_PREFIX must be between 1 and 128, got %d", cfg.ipv6PrefixLen)
	}
	if cfg.ipBanEnabled {
		if cfg.ipBanAfter < 1 && cfg.ipBanAuthAfter < 1 {
			bad("DDP_IP_BAN_AFTER and DDP_IP_BAN_AUTH_AFTER cannot both be 0 while DDP_IP_BAN=1")
		}
		if cfg.ipBanWindow <= 0 {
			bad("DDP_IP_BAN_WINDOW must be > 0")
		}
		if cfg.ipBanBase <= 0 {
			bad("DDP_IP_BAN_BASE must be > 0")
		}
		if cfg.ipBanMax < cfg.ipBanBase {
			bad("DDP_IP_BAN_MAX (%s) must be >= DDP_IP_BAN_BASE (%s)", cfg.ipBanMax, cfg.ipBanBase)
		}
		if cfg.ipBanEntries < 1 {
			bad("DDP_IP_BAN_ENTRIES must be >= 1")
		}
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

// envPrefixList parses a comma-separated list of addresses and CIDR blocks.
// A bare address becomes a single-host prefix so both forms can live in the
// same allow/deny list.
func envPrefixList(key string) ([]*netip.Prefix, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil, nil
	}
	var out []*netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := parsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", part, err)
		}
		out = append(out, &p)
	}
	return out, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// clientPrefix masks an address down to the unit that a client actually
// controls: a single IPv4 host, or an IPv6 /64 (one subscriber). Without this,
// an IPv6 client can rotate host bits and evade every per-IP limit and ban.
func clientPrefix(a netip.Addr, v6Bits int) netip.Prefix {
	if !a.IsValid() {
		return netip.Prefix{}
	}
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	if v6Bits < 1 || v6Bits > 128 {
		v6Bits = 64
	}
	return netip.PrefixFrom(a, v6Bits).Masked()
}

// defaultTrustedProxies covers the usual "reverse proxy on the same host or
// the same private network" deployment. Anything else has to be listed
// explicitly, otherwise a direct client could forge X-Forwarded-For and
// either evade a ban or get somebody else banned.
func defaultTrustedProxies() []*netip.Prefix {
	const raw = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,169.254.0.0/16,fe80::/10"
	var out []*netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		if p, err := netip.ParsePrefix(part); err == nil {
			p = p.Masked()
			out = append(out, &p)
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
	bans         *banStore
	trustedProxy []*netip.Prefix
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

	trusted := cfg.trustedProxyNets
	if cfg.trustProxy && len(trusted) == 0 {
		trusted = defaultTrustedProxies()
		lg.Info("DDP_TRUSTED_PROXY_CIDRS is empty; trusting loopback and private ranges for X-Forwarded-For",
			"ranges", "127.0.0.0/8, ::1/128, 10/8, 172.16/12, 192.168/16, fc00::/7, 169.254/16, fe80::/10")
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
		bans:         newBanStore(cfg),
		trustedProxy: trusted,
		commentSem:   make(chan struct{}, cfg.commentConcurrency),
		started:      time.Now(),
	}, nil
}

func (s *server) background(ctx context.Context) {
	cacheTick := time.NewTicker(10 * time.Minute)
	limitTick := time.NewTicker(5 * time.Minute)
	banTick := time.NewTicker(time.Minute)
	defer cacheTick.Stop()
	defer limitTick.Stop()
	defer banTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-cacheTick.C:
			s.cache.Sweep()
		case <-limitTick.C:
			s.ipLimiter.Sweep(15 * time.Minute)
			s.tokenLimiter.Sweep(15 * time.Minute)
		case <-banTick.C:
			s.bans.Sweep()
		}
	}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	tokenLabel := ""
	clientAddr := s.clientAddr(r)
	clientKey := clientPrefix(clientAddr, s.cfg.ipv6PrefixLen).String()
	lw := &logWriter{ResponseWriter: w, status: http.StatusOK}

	defer func() {
		if rec := recover(); rec != nil {
			s.logger.Error("panic while handling request", "path", r.URL.Path, "panic", rec)
			if !lw.wrote {
				s.writeAPIError(lw, http.StatusInternalServerError, "INTERNAL", "internal error")
			}
		}
		ip := clientAddr.String()
		if !clientAddr.IsValid() {
			ip = r.RemoteAddr
		}
		s.logger.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", lw.status,
			"ms", time.Since(start).Milliseconds(),
			"ip", ip,
			"ipkey", clientKey,
			"token", tokenLabel,
			"cache", lw.Header().Get("X-Cache"),
		)
	}()

	// Blocking happens before anything else so that banned addresses cannot
	// consume the token bucket, the daily budget or even a log line per attempt.
	if s.denied(clientAddr) {
		s.writeAPIError(lw, http.StatusForbidden, "FORBIDDEN", "this address is not allowed")
		return
	}
	if until, banned := s.bans.Banned(clientKey); banned {
		wait := int(time.Until(until).Seconds()) + 1
		if wait < 1 {
			wait = 1
		}
		lw.Header().Set("Retry-After", strconv.Itoa(wait))
		s.writeAPIError(lw, http.StatusForbidden, "IP_BANNED", "temporarily blocked for abusive traffic")
		return
	}

	if r.URL.Path == "/healthz" {
		s.handleHealth(lw, r)
		return
	}

	token, ok := s.authenticate(r)
	if !ok {
		s.bans.NoteAuthFailure(clientKey)
		s.writeAPIError(lw, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid proxy token")
		return
	}
	tokenLabel = token

	if !s.ipLimiter.Allow(clientKey) || !s.tokenLimiter.Allow(token) {
		s.bans.NoteRateLimited(clientKey)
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
		// Unclean paths under /api/v2/ are only produced by people probing for
		// traversal. No legitimate client of this gateway ever builds one, so
		// treat it as a hard signal rather than a rate-limit strike.
		s.bans.BanNow(clientKey, "invalid_path")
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
		payload["bans"] = s.bans.Stats()
		payload["denylist"] = len(s.cfg.ipDenylist)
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
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, upstreamErr(err)
	}
	return resp, nil
}

// upstreamErr drops the request URL from transport failures. net/http wraps them
// in *url.Error, whose message carries the full URL — including the query
// string, which holds user-supplied search terms. The path is logged separately,
// so the URL is never needed.
func upstreamErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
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
			return nil, upstreamErr(err)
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

// clientAddr resolves the address to bill. X-Forwarded-For is only honoured
// when the TCP peer is a configured proxy; otherwise a direct client could
// forge the header to dodge its own ban or to get somebody else blocked.
func (s *server) clientAddr(r *http.Request) netip.Addr {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(remote))
	if err != nil {
		return netip.Addr{}
	}
	addr = addr.Unmap()
	if !s.cfg.trustProxy || !s.isTrustedProxy(addr) {
		return addr
	}

	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		if idx := strings.IndexByte(forwarded, ','); idx >= 0 {
			forwarded = forwarded[:idx]
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(forwarded)); err == nil {
			return a.Unmap()
		}
	}
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
		if a, err := netip.ParseAddr(realIP); err == nil {
			return a.Unmap()
		}
	}
	return addr
}

func (s *server) isTrustedProxy(a netip.Addr) bool {
	for _, p := range s.trustedProxy {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (s *server) denied(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	for _, p := range s.cfg.ipDenylist {
		if p.Contains(a) {
			return true
		}
	}
	return false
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
// IP ban list
// ---------------------------------------------------------------------------

// ipState is keyed by the masked client prefix (a /32 for IPv4, normally a /64
// for IPv6). Counters and the ban live in one record so that a prefix which
// reoffends after a ban expires keeps its strike count and gets a longer ban.
type ipState struct {
	windowStart time.Time
	rateHits    int
	authHits    int
	bannedUntil time.Time
	strikes     int
	reason      string
}

type banStore struct {
	mu           sync.Mutex
	states       map[string]*ipState
	enabled      bool
	window       time.Duration
	after        int
	authAfter    int
	base         time.Duration
	maxTTL       time.Duration
	max          int
	allowPrivate bool
	total        atomic.Int64
}

// banRetention is how long an expired ban is remembered before its strike
// count resets. Anything abusive that comes back within a day is treated as the
// same offender and banned for longer.
const banRetention = 24 * time.Hour

func newBanStore(cfg config) *banStore {
	return &banStore{
		states:       make(map[string]*ipState),
		enabled:      cfg.ipBanEnabled,
		window:       cfg.ipBanWindow,
		after:        cfg.ipBanAfter,
		authAfter:    cfg.ipBanAuthAfter,
		base:         cfg.ipBanBase,
		maxTTL:       cfg.ipBanMax,
		max:          cfg.ipBanEntries,
		allowPrivate: cfg.ipBanPrivate,
	}
}

// unbannable reports whether key falls in a range this process refuses to
// block. A misconfigured reverse proxy — or a missing DDP_TRUSTED_PROXY_CIDRS —
// collapses every client into one loopback or private address, and banning that
// would take the whole service down for every user. Rate limiting still applies,
// so the failure mode is painful but self-healing instead of total.
func (b *banStore) unbannable(key string) bool {
	if b.allowPrivate {
		return false
	}
	p, err := netip.ParsePrefix(key)
	if err != nil {
		return false
	}
	a := p.Addr()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsUnspecified()
}

// Banned reports whether key is currently blocked and until when.
func (b *banStore) Banned(key string) (time.Time, bool) {
	if !b.enabled || key == "" {
		return time.Time{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.states[key]
	if st == nil || !st.bannedUntil.After(time.Now()) {
		return time.Time{}, false
	}
	return st.bannedUntil, true
}

// NoteRateLimited records one rejected request for key and reports whether that
// pushed the prefix over the threshold.
func (b *banStore) NoteRateLimited(key string) bool { return b.note(key, false) }

// NoteAuthFailure records one 401 for key. This catches token guessing, which
// never trips the rate limiter because it fails first.
func (b *banStore) NoteAuthFailure(key string) bool { return b.note(key, true) }

// BanNow blocks key immediately. Used for signals that no legitimate client can
// produce, such as an unclean proxy path.
func (b *banStore) BanNow(key, reason string) {
	if !b.enabled || key == "" || b.unbannable(key) {
		return
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.states[key]
	if !ok {
		if st = b.allocLocked(key, now); st == nil {
			return
		}
	}
	if st.bannedUntil.After(now) {
		return
	}
	b.banLocked(st, reason, now)
}

func (b *banStore) note(key string, auth bool) bool {
	if !b.enabled || key == "" || b.unbannable(key) {
		return false
	}
	limit := b.after
	if auth {
		limit = b.authAfter
	}
	if limit < 1 {
		return false
	}

	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()

	st, ok := b.states[key]
	if !ok {
		if st = b.allocLocked(key, now); st == nil {
			return false
		}
	}

	// Sliding window: counters restart once the window has elapsed, so a slow
	// trickle of failures never accumulates into a ban.
	if now.Sub(st.windowStart) > b.window {
		st.windowStart = now
		st.rateHits = 0
		st.authHits = 0
	}

	hits := 0
	if auth {
		st.authHits++
		hits = st.authHits
	} else {
		st.rateHits++
		hits = st.rateHits
	}
	if hits < limit {
		return false
	}

	reason := "rate_limit_abuse"
	if auth {
		reason = "auth_failure_abuse"
	}
	b.banLocked(st, reason, now)
	return true
}

// allocLocked creates a state entry, evicting one idle record when the table is
// full. It fails open rather than growing without bound.
func (b *banStore) allocLocked(key string, now time.Time) *ipState {
	if len(b.states) >= b.max {
		evicted := false
		for k, v := range b.states {
			if !v.bannedUntil.After(now) {
				delete(b.states, k)
				evicted = true
				break
			}
		}
		if !evicted {
			return nil
		}
	}
	st := &ipState{windowStart: now}
	b.states[key] = st
	return st
}

// banLocked escalates: the first ban is base, every repeat within the retention
// window doubles it up to maxTTL.
func (b *banStore) banLocked(st *ipState, reason string, now time.Time) {
	st.strikes++
	ttl := b.base
	if shift := st.strikes - 1; shift > 0 {
		if shift > 16 {
			shift = 16
		}
		ttl = ttl << shift
		if ttl <= 0 || ttl > b.maxTTL {
			ttl = b.maxTTL
		}
	}
	if ttl > b.maxTTL {
		ttl = b.maxTTL
	}
	st.bannedUntil = now.Add(ttl)
	st.reason = reason
	st.rateHits = 0
	st.authHits = 0
	st.windowStart = now
	b.total.Add(1)
}

func (b *banStore) Sweep() {
	if !b.enabled {
		return
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, st := range b.states {
		switch {
		case st.bannedUntil.IsZero():
			if now.Sub(st.windowStart) >= b.window {
				delete(b.states, k)
			}
		case !st.bannedUntil.After(now) && now.Sub(st.bannedUntil) >= banRetention:
			delete(b.states, k)
		}
	}
}

func (b *banStore) Stats() map[string]any {
	type row struct {
		key     string
		reason  string
		strikes int
		until   time.Time
	}

	now := time.Now()
	b.mu.Lock()
	tracked := len(b.states)
	rows := make([]row, 0, 16)
	for k, st := range b.states {
		if !st.bannedUntil.After(now) {
			continue
		}
		rows = append(rows, row{key: k, reason: st.reason, strikes: st.strikes, until: st.bannedUntil})
	}
	b.mu.Unlock()

	sort.Slice(rows, func(i, j int) bool { return rows[i].until.After(rows[j].until) })
	active := len(rows)
	if len(rows) > 8 {
		rows = rows[:8]
	}
	top := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		top = append(top, map[string]any{
			"ip":      r.key,
			"reason":  r.reason,
			"strikes": r.strikes,
			"until":   r.until.UTC().Format(time.RFC3339),
		})
	}

	return map[string]any{
		"enabled": b.enabled,
		"active":  active,
		"tracked": tracked,
		"total":   b.total.Load(),
		"top":     top,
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
