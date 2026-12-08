# dandanplay-gateway

给弹幕客户端用的**签名网关**：AppId/AppSecret 只存在服务器上，客户端只拿一个
proxy token，就能以与 `api.dandanplay.net` 完全相同的路径和参数访问整个
`/api/v2/*`。

单文件 Go、零第三方依赖、`CGO_ENABLED=0` 静态编译，适合丢在一台国内 VPS 上。

```
插件 / 客户端  ──X-Proxy-Token──▶  gateway  ──X-AppId / X-Timestamp / X-Signature──▶  api.dandanplay.net
                                    │
                                    ├─ /api/v2/* 全量转发（方法/路径/query/body/JWT 原样）
                                    ├─ 5 个常用只读接口：参数校验 + TTL 缓存
                                    ├─ 每 token / 每 IP 令牌桶 + IP 封禁 + 每日上游预算
                                    └─ 弹幕 302 到 CDN：body 模式跟随后缓存，redirect 模式直接透传
```

签名算法与官方一致：

```
X-Signature = base64(sha256(AppId + Timestamp + Path + AppSecret))
```

`Path` 只含路径（如 `/api/v2/comment/123`），不含域名与 query；时间戳为秒。
网关每次请求现算，不做签名缓存。

网关路径与方法**完全一致**：把客户端的 baseURL 从 `https://api.dandanplay.net`
换成 `https://ddp.example.com` 即可。唯一新增的是 `X-Proxy-Token`，它替代了
客户端的 AppId/签名。

## 为什么不是"签名分发服务"

签名只绑定 path，不绑定调用方。把签名发给客户端等于发放一张在时间窗内可无限
重放的通行证：你既看不到真实调用量，也无法缓存，滥用被封的是你的 AppId。
代理模式则把"谁在用、用了多少、能不能命中缓存"全部收回服务端。

## 快速开始

要求 Go **1.19+**（只用到标准库；`atomic.Int64` 是 1.19 引入的）。

```bash
go test ./...            # 20 个用例，自带假上游，不联网
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dandanplay-gateway .
```

本地试跑：

```bash
export DDP_APP_ID='你的 AppId'
export DDP_APP_SECRET='你的应用密钥'
export DDP_PROXY_TOKENS='dev-token'
./dandanplay-gateway
```

```bash
curl -s 'http://127.0.0.1:8787/healthz'
curl -s -H 'X-Proxy-Token: dev-token' \
  --get --data-urlencode 'anime=孤独摇滚' \
  'http://127.0.0.1:8787/api/v2/search/episodes'
```

## 接口

鉴权只认 `X-Proxy-Token: <token>`。`Authorization` 不再作为网关口令，它会被原样
转发给上游，用于 dandanplay 的用户 JWT。

### 默认全量转发

除网关自有的 `/healthz` 外，所有 clean 的 `/api/v2/*` 路径都会转发到
`https://api.dandanplay.net` 的同名路径，方法、query、body、`Authorization` 和
上游状态码都保留：

```bash
TOKEN='dev-token'
BASE='http://127.0.0.1:8787'

curl -s -H "X-Proxy-Token: $TOKEN" \
  "$BASE/api/v2/bangumi/season/anime?year=2026&month=1"
curl -s -H "X-Proxy-Token: $TOKEN" -H "Authorization: Bearer $USER_JWT" \
  "$BASE/api/v2/user/favorites"
```

- 参数原样透传，不做白名单；未知端点交给上游决定（通常 404）。
- 响应不缓存（很多是用户态数据），额外加 `X-Proxy-Cache: BYPASS`；带
  `Authorization` 时再加 `Cache-Control: no-store`。
- 拒绝 `..`、`//`、尾部斜杠等非 clean 路径，避免用 dot-segment 跳出 `/api/v2/`
  前缀。
- `POST/PUT/PATCH/DELETE` 默认关闭；要登录、发弹幕、改收藏时设
  `DDP_PROXY_WRITES=1`。

### 5 个带缓存与校验的接口

弹幕客户端的主路径额外做了参数白名单、类型校验和 TTL 缓存：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/v2/search/anime?keyword=&type=&v2=` | 关键词搜作品 |
| GET | `/api/v2/search/episodes?anime=&episode=&tmdbId=&tmdbIdType=&v2=` | 搜作品 + 剧集 |
| GET | `/api/v2/bangumi/{bangumiId}` | 作品详情与剧集列表 |
| POST | `/api/v2/match` | 按文件名/hash 匹配，body 原样转发（≤64 KB） |
| GET | `/api/v2/comment/{episodeId}?from=&withRelated=&chConvert=` | 弹幕，见下节 |

这几个接口未列出的 query 参数会被丢弃，也不参与缓存键，避免用随机参数制造
cache miss 刷配额；参数值做类型/枚举校验（如 `type` 必须是 `tvseries`/`movie`，
`v2` 必须是布尔），非法值返回 400。

```bash
curl -s -H "X-Proxy-Token: $TOKEN" "$BASE/api/v2/search/anime?keyword=bocchi"
curl -s -H "X-Proxy-Token: $TOKEN" "$BASE/api/v2/bangumi/4242"
curl -s -H "X-Proxy-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"fileName":"[Sub] Bocchi the Rock - 01.mkv"}' "$BASE/api/v2/match"
curl -s -H "X-Proxy-Token: $TOKEN" \
  "$BASE/api/v2/comment/123450001?withRelated=true&chConvert=1"
curl -s -H "X-Proxy-Token: $TOKEN" "$BASE/healthz?detail=1"
```

`withRelated` 只接受 `true/false/1/0/yes/no`，`chConvert` 只接受 `0/1/2`，
`from` 必须是非负整数。

## 两种弹幕模式

`/api/v2/comment/{id}` 在上游是 **302 到弹幕 CDN**。网关有两种处理方式：

| | `body`（默认） | `redirect` |
| --- | --- | --- |
| 客户端收到 | `200` + 弹幕 JSON | `302` + CDN `Location` |
| VPS 带宽 | 每个缓存周期完整下载一次弹幕 | 几乎为零 |
| 缓存 | 缓存正文，命中后零上游请求 | 缓存 `Location` 30 秒 |
| 客户端要求 | 无，普通 GET 即可 | 必须手动跟随 302，且**不能**把 `X-Proxy-Token` 带给 CDN |
| 适用 | 带宽充足、想少踩坑 | 小带宽 VPS、用户量大 |

如果你的 VPS 只有 3~5 Mbps、弹幕正文又有几 MB，选 `redirect` 能省掉绝大部分
出网流量；但要注意：

- Android 9+ 默认禁止明文 HTTP。若 CDN 的 `Location` 是 `http://`，客户端要么
  允许 cleartext，要么改用 `body` 模式。
- 跟随 302 时用一个新的请求，只带 `Accept` / `User-Agent`，不要复用原请求头，
  否则 proxy token 会泄露给 CDN。
- 网关返回的 `Location` 已解析为绝对地址，并做过 scheme/host 校验。

建议先用 `body` 跑通，观察 `healthz?detail=1` 里的流量与命中率，再决定是否切
`redirect`。缓存键里带了模式，切换后旧缓存不会串用，会自然失效。

## 缓存与配额

缓存只作用于上面 5 个带校验的接口；全量转发的其他路径不缓存。官方建议按数据
变动频率设置缓存（见[缓存建议](https://doc.dandanplay.com/open/)），默认值已经
按保守值配好：

| 数据 | 缓存键 | 默认 TTL |
| --- | --- | --- |
| 搜索 | 规范化关键词 + episode | 6h |
| 作品详情 | animeId | 12h |
| 弹幕 | episodeId + withRelated + chConvert | 2h（redirect 模式 30s） |
| 匹配 | 请求体 sha256 | 24h |

同时有四道闸，从外到内：

1. **静态黑名单** `DDP_IP_DENYLIST`：启动时加载，命中直接 `403 FORBIDDEN`，
   连鉴权和限流都不过。用于手工封掉明确的滥用源。
2. **自动封禁**：窗口内累计触发限流或鉴权失败达到阈值即封禁，默认首次 10 分钟，
   24 小时内再犯翻倍，最长 1 小时。独立的 `..//` 之类非 clean 路径会**立即**封禁
   ——正常客户端不会构造这种请求。封禁状态挂在聚合后的客户端前缀上
   （IPv4 是 `/32`，IPv6 默认是 `/64`），所以换 IPv6 地址绕不过去。
   默认**不封**回环与私有网段：反代配错时所有请求会塌缩成一个内网地址，封掉它
   等于全站宕机，保持这个默认值就能退化成"只限流、不封禁"。
3. **每 IP / 每前缀令牌桶**：默认 120 req/min、突发 60。限流键同样是聚合后的前缀。
4. **每 token 令牌桶**：默认 20 req/s、突发 60。注意 token 是所有客户端共享的，
   所以这个值要按"整个应用的粗上限"来理解，不是单用户限额。

最里面的兜底是**每日上游预算** `DDP_DAILY_BUDGET`（默认 5000，按 UTC 日重置）。
到线后缓存继续命中，未命中返回 `429 BUDGET_EXHAUSTED`。建议设为后台配额上限的
70%~80%。IP 层只负责把滥用变慢、变贵，真正限制损失的是这个预算。

被封禁的客户端会收到 `403 IP_BANNED` 和 `Retry-After`。运维侧可以用
`/healthz?detail=1` 看 `bans` 段：当前封禁数、累计封禁次数、以及最晚解封的
前 8 个条目（含原因和击打次数）。

弹弹play 从 **2026-06-25** 起启用项目分层与配额（基础 / 开源非商业 / 社区合作 /
闭源 / 商业 / 企业），超出日或月限额会被限制调用；搜索、弹幕这类重接口另有异常
调用检测（[配额说明](https://dev.dandanplay.com/PublicPage/Quota)）。开源非商业项目
记得去开发者中心申请对应层级，并把缓存当默认配置而不是优化项。

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DDP_APP_ID` | 必填 | 弹弹play AppId |
| `DDP_APP_SECRET` | 必填 | 应用密钥 1 或 2（轮换密钥，任一有效） |
| `DDP_PROXY_TOKENS` | 必填 | 逗号分隔；为空则拒绝启动（除非 `DDP_INSECURE_NO_AUTH=1`） |
| `DDP_ADDR` | `:8787` | 监听地址，建议 `127.0.0.1:8787` |
| `DDP_UPSTREAM` | `https://api.dandanplay.net` | 仅测试或自建镜像时修改 |
| `DDP_COMMENT_MODE` | `body` | `body` / `redirect` |
| `DDP_PROXY_ALL` | `1` | 转发整个 `/api/v2/*`；`0` 只保留 5 个接口 |
| `DDP_PROXY_WRITES` | `0` | 允许 POST/PUT/PATCH/DELETE 透传（登录、发弹幕等） |
| `DDP_MAX_BODY_KB` | `1024` | 透传请求体上限 |
| `DDP_TRUST_PROXY` | `0` | 反代后面置 `1`，才会信任 `X-Forwarded-For` |
| `DDP_TRUSTED_PROXY_CIDRS` | 空 | 只采信来自这些地址的 XFF；空 = 回环 + 私有网段 |
| `DDP_IP_DENYLIST` | 空 | 永久封禁的 IP/CIDR，启动时加载 |
| `DDP_IPV6_PREFIX` | `64` | IPv6 聚合前缀，同一 `/64` 视为一个客户端 |
| `DDP_IP_BAN` | `1` | 是否启用自动封禁 |
| `DDP_IP_BAN_WINDOW` | `10m` | 触发计数窗口 |
| `DDP_IP_BAN_AFTER` | `30` | 窗口内限流次数达到即封禁，`0` 关闭该信号 |
| `DDP_IP_BAN_AUTH_AFTER` | `50` | 窗口内 401 次数达到即封禁，`0` 关闭该信号 |
| `DDP_IP_BAN_BASE` | `10m` | 首次封禁时长 |
| `DDP_IP_BAN_MAX` | `1h` | 封禁时长上限（再犯按 2 倍递增） |
| `DDP_IP_BAN_ENTRIES` | `20000` | 封禁表容量上限，满了淘汰最旧的未封禁项 |
| `DDP_IP_BAN_PRIVATE` | `0` | 是否封禁回环/私有网段；保持 `0` 可避免反代配错时全站被封 |
| `DDP_PER_TOKEN_RPS` | `20` | 每 token 每秒补充的令牌数（token 全体客户端共享） |
| `DDP_PER_TOKEN_BURST` | `60` | 每 token 突发上限 |
| `DDP_PER_IP_RPM` | `120` | 每 IP（IPv6 为每 `/64`）每分钟请求数 |
| `DDP_DAILY_BUDGET` | `5000` | 每日上游请求预算，`0` 为不限 |
| `DDP_CACHE_MB` | `64` | 缓存字节上限，`0` 关闭缓存 |
| `DDP_CACHE_ENTRIES` | `512` | 缓存条目上限 |
| `DDP_TTL_SEARCH` | `6h` | Go duration 语法，如 `90m`、`12h`、`168h`（不支持 `d`） |
| `DDP_TTL_BANGUMI` | `12h` | 同上 |
| `DDP_TTL_COMMENT` | `2h` | 同上 |
| `DDP_TTL_MATCH` | `24h` | 同上 |
| `DDP_TTL_REDIRECT` | `30s` | redirect 模式下 `Location` 的缓存时间 |
| `DDP_MAX_JSON_MB` | `8` | 搜索/详情响应体上限 |
| `DDP_MAX_COMMENT_MB` | `32` | 弹幕正文上限 |
| `DDP_MAX_MATCH_KB` | `64` | `/api/v2/match` 请求体上限 |
| `DDP_COMMENT_CONCURRENCY` | `8` | 同时下载弹幕的最大并发，用于限制内存峰值 |
| `DDP_LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error` |
| `DDP_INSECURE_NO_AUTH` | `0` | 仅限本机调试：无 token 也放行 |
| `DDP_USER_AGENT` | `dandanplay-gateway/1.0.0` | 发往上游的 UA |
| `DDP_ALLOW_PRIVATE_REDIRECTS` | `0` | 仅测试用，允许 302 到内网地址 |

时间单位是 Go 的 `time.ParseDuration`：`ns`、`us`、`ms`、`s`、`m`、`h`。

## 部署（systemd + Caddy）

```bash
# 1. 交叉编译（在本地或 VPS 上）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dandanplay-gateway .

# 2. 安装
sudo useradd --system --no-create-home --shell /usr/sbin/nologin dandanplay
sudo install -d -m 0755 /opt/dandanplay-gateway
sudo install -m 0755 dandanplay-gateway /opt/dandanplay-gateway/
sudo install -m 0644 README.md /opt/dandanplay-gateway/

# 3. 配置（0640，密钥只给 root 和运行用户读）
sudo install -d -m 0750 -o root -g dandanplay /etc/dandanplay-gateway
sudo install -m 0640 -o root -g dandanplay .env.example /etc/dandanplay-gateway/env
sudo editor /etc/dandanplay-gateway/env

# 4. systemd
sudo install -m 0644 deploy/dandanplay-gateway.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dandanplay-gateway
sudo systemctl status dandanplay-gateway

# 5. 反代 + 自动 HTTPS
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile    # 或并入现有配置
sudo systemctl reload caddy

# 6. 冒烟
chmod +x smoke.sh && BASE=https://ddp.example.com TOKEN='你的 token' ./smoke.sh
```

Nginx 的话等价配置：

```nginx
location / {
    proxy_pass http://127.0.0.1:8787;
    proxy_set_header Host $host;
    # 覆盖写，而不是 append：避免客户端自带的 XFF 被拼进来伪造 IP
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 150s;
}
```

反代后面务必 `DDP_TRUST_PROXY=1`；直接暴露公网时保持 `0`，否则伪造 XFF 就能
绕过每 IP 限流。Caddy 的默认行为是写入真实客户端 IP，但仍建议上线后看一眼日志
里的 `ip` 字段是否符合预期，不符合就调整 `trusted_proxies`。

没有域名时不要直接把 `8787` 明文暴露到公网——proxy token 会在链路上裸奔。可以：

- 安全组/防火墙只放行固定来源 IP；
- 用 Cloudflare Tunnel、frp 或 WireGuard 套一层，再由隧道对端终止 TLS；
- 或 Caddy `tls internal` 自签，但 Android 客户端信任自签 CA 比较麻烦，不推荐。

## 接入 Plugscape（Kotlin / Ktor 示例）

网关只暴露自己的 token，插件侧永远拿不到 AppSecret。Host 层加一个
`DandanplayClient`，baseUrl 与 token 走设置项，插件 API 保持
`getDanmaku(episodeId)` 不变：

```kotlin
class DandanplayGateway(
    private val baseUrl: String,
    private val token: String,
    private val client: HttpClient = HttpClient(),
) {
    suspend fun searchEpisodes(anime: String, episode: String? = null): String =
        client.get("$baseUrl/api/v2/search/episodes") {
            header("X-Proxy-Token", token)
            parameter("anime", anime)
            episode?.let { parameter("episode", it) }
        }.bodyAsText()

    suspend fun comments(episodeId: Long, chConvert: Int = 1): String =
        client.get("$baseUrl/api/v2/comment/$episodeId") {
            header("X-Proxy-Token", token)
            parameter("withRelated", true)
            parameter("chConvert", chConvert)
        }.bodyAsText()
}
```

`body` 模式返回的就是弹幕 JSON，可直接交给现有的 dandanplay 解析器；
`redirect` 模式需要把 `followRedirects` 关掉，再手写一次不带 token 的 GET。
Host 侧再按 episodeId 做一层本地缓存，是最省上游配额的做法。

## 错误码

| HTTP | `errorCode` | 含义与处理 |
| --- | --- | --- |
| 400 | `BAD_REQUEST` | 参数缺失/格式不对（含非法 episodeId、非法 query、非 clean 路径） |
| 401 | `UNAUTHORIZED` | token 缺失或不匹配 |
| 403 | `FORBIDDEN` | 地址在 `DDP_IP_DENYLIST` 里，静态拒绝 |
| 403 | `IP_BANNED` | 自动封禁中，按 `Retry-After` 等待；不要立即重试，继续请求会延长封禁 |
| 403 | `WRITES_DISABLED` | 写方法被 `DDP_PROXY_WRITES=0` 拦住 |
| 404 | `NOT_FOUND` | 路由不存在，或上游资源不存在 |
| 405 | `METHOD_NOT_ALLOWED` | 已知路由的方法不对，看 `Allow` 头 |
| 413 | `PAYLOAD_TOO_LARGE` | `/api/v2/match` 请求体超限 |
| 429 | `RATE_LIMITED` | 本地令牌桶，按 `Retry-After` 重试 |
| 429 | `BUDGET_EXHAUSTED` | 当日上游预算用完，缓存仍可用 |
| 429 | `UPSTREAM_RATE_LIMIT` | 弹弹play 限流，退避并减少调用 |
| 502 | `UPSTREAM_AUTH` | AppId/密钥/时间戳有问题，**不要重试** |
| 502 | `UPSTREAM_ERROR` | 上游 5xx |
| 502 | `UPSTREAM_UNAVAILABLE` | 网络、DNS、超时或弹幕下载失败 |
| 502 | `UPSTREAM_TOO_LARGE` | 上游响应超过 `DDP_MAX_*` |
| 500 | `INTERNAL` | 兜底 |
| 503 | `BUSY` | 弹幕下载并发已满（默认等待 5 秒后放弃） |

### 排错

```bash
journalctl -u dandanplay-gateway -f          # 网关日志
curl -s -H "X-Proxy-Token: $TOKEN" 'http://127.0.0.1:8787/healthz?detail=1' | jq
date -u; timedatectl status                  # 时间偏差会导致 403 Invalid Signature
curl -sS -o /dev/null -w '%{http_code}\n' https://api.dandanplay.net/swagger   # VPS 出网
```

- `502 UPSTREAM_AUTH` + `Invalid Signature`：密钥写错，或服务器时间漂移。
- `502 UPSTREAM_AUTH` + `Invalid AppId`：AppId 与环境不匹配（测试/生产混用）。
- `429 UPSTREAM_RATE_LIMIT`：上游触发配额或检测，调大 TTL、调小预算，别加并发。
- `redirect` 模式下客户端拿到 `403`：CDN 链接过期或被客户端改写，切 `body`。
- 所有请求都 `429 RATE_LIMITED`：检查 `DDP_TRUST_PROXY` 与反代是否覆盖 XFF。
- 所有请求都 `403 IP_BANNED` 且日志里 `ip` 是反代的地址：说明
  `DDP_TRUSTED_PROXY_CIDRS` 没覆盖反代，XFF 被忽略后全站共用了一个键。正常情况
  下回环/私有地址默认不会被封（`DDP_IP_BAN_PRIVATE=0`），所以只有显式打开过这个
  开关才会全站宕机。先补齐 CIDR、把开关调回 `0`，再重启清空封禁表。
- 单个 IP 后面一批用户同时 `403 IP_BANNED`：多半是移动网络 CGNAT。调小
  `DDP_IP_BAN_MAX`（比如 `15m`）并调大 `DDP_IP_BAN_AFTER`，或者把该网段加进
  `DDP_TRUSTED_PROXY_CIDRS` 之外的白名单逻辑——当前版本没有白名单，只能靠延长
  而不是加固封禁。
- `..//` 一类请求会**立刻**触发封禁。如果反代或健康检查器改写了路径，它自己会被
  封掉；把检查器来源放进 `DDP_IP_DENYLIST` 之外，或让它直连 `/healthz`。

## 安全与合规

- 密钥只放 `EnvironmentFile`（0640）或 systemd `LoadCredential`，不要进 git、不要
  打进客户端；`.env` 已在 `.gitignore` 里。
- 默认只读；`DDP_PROXY_WRITES=1` 才会转发写方法。打开写接口后，任何拿到 proxy
  token 的人都能用你的 AppId 登录、发弹幕、改收藏——不要把这种实例开放给不可信
  客户端，并务必配好限流与预算。
- 用户 JWT 只在请求期间透传，网关不落盘、不写日志；带 `Authorization` 的请求
  一律绕过缓存，并回 `Cache-Control: no-store`。
- 每个请求记一行 `level=INFO msg="request"`，字段为 `method` / `path` / `status` /
  `ms` / `ip` / `ipkey` / `token` / `cache`。**不记** query string、请求体、响应体、
  `Authorization`、`X-Proxy-Token` 原文（只记 `tok_xxxxxxxx` 前缀）。上游网络
  失败时 `err` 会剥掉 URL 只留底层原因，所以搜索关键词不会进日志。
- `ip` 是精确地址，`ipkey` 是聚合后的限流键（IPv4 `/32`、IPv6 `/64`）。IP 属
  个人信息，保留期由 journald 的 `SystemMaxUse` 决定；如果只做限流取证、不需要
  逐地址审计，可以只留 `ipkey`（改一行，暂未做成开关）。
- 跟随 CDN 302 时**不转发** `X-AppId` / `X-Signature` / `X-AppSecret`，只发
  `Accept` 与 `User-Agent`；有单测覆盖。
- 客户端内置的 proxy token 在开源客户端里必然可见，它只防路人；真正的边界是
  `/api/v2/` 前缀 + IP 封禁 + 限流 + 每日预算。
- `X-Forwarded-For` 只从 `DDP_TRUSTED_PROXY_CIDRS` 内的对端采信。**反代必须覆盖
  写 XFF**（`proxy_set_header X-Forwarded-For $remote_addr`），而不是追加——否则
  客户端自带的 XFF 会被拼进来，既能伪造 IP 绕过封禁，也能让别人被封。
- 封禁表在进程内，重启即清空。要把封禁熬过重启，用 `DDP_IP_DENYLIST` 固化。
- 建议配置两个 `DDP_PROXY_TOKENS`（滚动更换），日志里只出现 `tok_xxxxxxxx` 前缀。
- 上游返回 403 时不要重试；重试只会放大封禁风险。
- 遵守[使用约定](https://doc.dandanplay.com/open/)：按需调用、必须缓存、禁止批量
  下载弹幕、未经授权不得商用。

## 已知限制

- 缓存、限流与封禁表都在进程内，多实例之间不共享；要横向扩展需要换 Redis。
- 封禁按客户端前缀计，IPv4 是 `/32`。移动网络的 CGNAT 会让一个出口 IP 对应很多
  真实用户，封禁会连带误伤——所以默认时长保守（10 分钟起、最长 1 小时），并把
  每日预算作为真正的兜底。
- 没有白名单：被误封的网段只能等它过期，或用 `DDP_IP_DENYLIST` 之外的手段处理。
- 没有 singleflight，冷启动时同一集并发未命中可能重复回源（可接受，必要时加）。
  弹幕下载并发由 `DDP_COMMENT_CONCURRENCY` 挡住，超出的请求排队 5 秒后 503。
- 每日预算按 UTC 零点重置，与弹弹play 后台的重置时刻可能不一致，留 20% 余量。
- `body` 模式单集正文上限 32 MB；`redirect` 模式依赖 CDN 链接可被客户端直接访问。
- 用户 JWT 由客户端提供并原样透传，网关不校验、不刷新，也不做文件 hash 计算
  （交给客户端/宿主）。

## 测试

```bash
go test ./...
```

30 个用例覆盖：签名参考向量、鉴权、搜索缓存、路径与 query 原样透传、方法限制、
bangumi 转发、match 转发、弹幕 body/redirect、上游 403 映射、限流、每日预算、
全量转发、写开关与 JWT 透传、路径穿越与非法前缀拦截、未知路由、非法 ID；
另含 IP 前缀归一化、静态黑名单、限流触发自动封禁、非 clean 路径立即封禁、
XFF 在可信/不可信对端下的不同行为、封禁时长递增、回环地址不被封禁、
上游失败日志不含 query。上游与 CDN 都是本地 `httptest`，不消耗弹弹play 配额。
