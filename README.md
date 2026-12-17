# scan · 网站指纹识别平台

批量 URL 存活探测 + 指纹识别 + 网页截图的资产梳理平台。

- **项目制**：扫描前新建项目，URL 归属项目；支持对项目内存活目标二次扫描
- **存活探测**：httpx 高并发探测（默认 50），无协议 URL 自动尝试 HTTPS → HTTP
- **指纹识别**：Wappalyzer 风格规则引擎 — headers / cookies / meta / html /
  scriptSrc / JS 全局变量 / DOM / favicon mmh3 / 主动探测路径，
  置信度加权（≥100 确认，40-99 疑似），implies/excludes 推断，版本提取
- **截图**：Playwright 持久化 Chromium，截图同时采集渲染后 DOM/JS 信号二次匹配
- **输入**：粘贴 URL 或上传 xlsx（自动提取全部 URL）
- **前端**：Next.js 15 + React 19

## 快速开始

```bash
# 后端
python3.11 -m venv .venv
.venv/bin/pip install -e ".[dev]"
playwright install chromium

# 首次启动前创建配置（不要把 .env 提交到仓库）
cp .env.example .env
# 填写 SCAN_MASTER_KEY 和 SCAN_INITIAL_ADMIN_PASSWORD

# 开发服务器（仅本机 HTTP）
SCAN_COOKIE_SECURE=false .venv/bin/uvicorn app.main:app --reload

# 前端开发
cd web && npm ci && npm run dev

# 生产构建
cd web && npm ci && npm run build && cd ..
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8000

# 另一个进程运行扫描 Worker（可横向启动多个）
.venv/bin/python -m app.jobs.worker
```

打开 http://localhost:8000。

## 安全配置

- 新数据库必须通过 `SCAN_INITIAL_ADMIN_PASSWORD` 设置至少 12 位的初始密码，不再提供源码默认密码。
- 登录使用随机、可撤销的服务器会话和 `HttpOnly` Cookie。生产环境必须通过 HTTPS 提供站点，并配置准确的 `SCAN_ALLOWED_ORIGINS`；`SCAN_COOKIE_SECURE=true` 为默认安全设置。
- 设置页保存的 FOFA、Hunter、Quake Key 使用 `SCAN_MASTER_KEY` 做认证加密。没有主密钥时拒绝保存密钥。已有明文 Key 的数据库需先配置主密钥再启动，启动迁移会删除明文副本。
- 扫描默认拒绝环回、内网、链路本地和保留地址。只有确实执行授权内网扫描时，才给独立内网 Worker 设置 `SCAN_ALLOW_PRIVATE_NETWORKS=true`；应用策略不能替代容器网络出口策略。
- 自动绕过验证码和防护不再默认执行，必须显式设置 `SCAN_ALLOW_EVASION=true`。
- 厂商 API 使用独立、严格校验证书的控制面客户端；目标扫描客户端不携带平台密钥或 Cookie。扫描结果的 TLS 校验策略与控制面隔离。
- 登录失败会持久化限流；修改密码会撤销全部会话。

旧的 Vue 前端仍保留在 `frontend/` 作为迁移期回滚代码；当前入口是 `web/`。

## 代理池与失效轮询

扫描设置中的 `proxy` 支持直接填写代理池：每行一个 HTTP/HTTPS/SOCKS4/SOCKS4A/SOCKS5/SOCKS5H 地址，也兼容原有的单个代理地址。

- **启动健康检查**：每轮扫描开始前优先用 HTTPS 目标并发检查代理节点，节点需连续通过两轮双并发探测，并按延迟过滤明显偏慢的节点；全部失败时才回退为全部参与探测。
- **单节点并发限制**：默认每个代理最多同时承载 4 个请求，且请求会避开已占满的节点、优先使用其他空闲健康节点，避免公共代理被扫描并发打满后出现 `Malformed reply`、断连或超时。
- **轮询与退避**：预热通过的节点按轮询顺序分配，每个目标默认最多尝试 3 个节点。代理握手失败或连接异常会让当前节点进入指数退避冷却，冷却结束后自动回到轮询；目标侧返回的 `Host unreachable` 等 SOCKS 应答不会误伤健康节点。
- **请求总超时与响应体上限**：单次节点请求包含读取响应体在内默认最多 30 秒，响应体最多读取 500KB，避免慢速流或大文件拖死整批扫描。
- **富化阶段预算**：单个存活目标的主动路径探测默认最多 90 秒、favicon 抓取最多 15 秒，超时后保留已采集的首页与指纹结果继续扫描。
- **浏览器一致出口**：存活探测成功后，Playwright 截图和抓包优先复用该目标成功的代理节点；截图失败时会换一个可用节点重试。
- **SOCKS4/4a 与 DNS**：Clash 中标注 `version: 4` / `4a` 的 SOCKS 节点分别导入为 `socks4://` / `socks4a://`，纯 SOCKS5 节点导入为 `socks5h://`（域名由代理端解析）。对必须本机解析的 SOCKS4 节点，扫描器依次通过阿里/腾讯 DoH、DNSPod/百度/114 UDP DNS 解析公网 A 记录并拒绝内网结果，避免本机 DNS 污染；若多个公网 DNS 仍无法解析，会自动改走 `socks5h://` 节点由代理端解析，TLS SNI 和 Host 始终保留原域名。
- **远程 DNS 策略**：代理模式下若本机 DNS 污染或解析失败，不再拦截公网域名，但仍拒绝字面内网 IP 及 `localhost`、`.local`、`.internal` 等本地主机名。

从 Clash Verge 导入可直接使用的节点：

```bash
.venv/bin/python tools/export_clash_proxies.py > /tmp/clash-proxies.txt
```

脚本默认读取当前 Clash Verge 的 `clash-verge.yaml`，输出其中 `http` / `https` / SOCKS4 / SOCKS4a / SOCKS5 节点，并跳过 `scan` 无法直接连接的 `trojan`、`vless` 等 Clash 专用协议节点。将输出内容粘贴到“系统配置 → 出站代理池”即可。

可调环境变量：`SCAN_PROXY_MAX_ATTEMPTS`（单目标最多尝试节点数，默认 3）、`SCAN_PROXY_REQUEST_TIMEOUT`（单节点请求总超时，默认 30 秒）、`SCAN_PROXY_MAX_BODY_BYTES`（响应体读取上限，默认 500000）、`SCAN_PROXY_SLOT_CONCURRENCY`（单节点并发上限，默认 4）、`SCAN_PROXY_WARMUP_CONCURRENCY`（预热并发，默认 16）、`SCAN_PROXY_WARMUP_TIMEOUT`（单次预热超时，默认 6 秒）、`SCAN_PROXY_MAX_LATENCY`（预热延迟上限，默认 5 秒）、`SCAN_PROXY_CHECK_URL`（健康检查地址）、`SCAN_PROXY_COOLDOWN_BASE`、`SCAN_PROXY_COOLDOWN_MAX`、`SCAN_PROBE_DEEP_TIMEOUT`（单目标主动路径探测总时长，默认 90 秒）、`SCAN_FAVICON_TIMEOUT`（单目标 favicon 抓取超时，默认 15 秒）。

## 后台任务

API 进程只接受命令并写入 `queued` 任务，不执行扫描。扫描由独立的 Worker 领取，任务租约、重试、取消和完成状态均保存在数据库中：

- 扫描 API 与任务插入在同一事务内；Worker 没有启动时任务保持排队，不会丢失。
- Worker 定期续租。进程失联后，过期租约会被回收；普通扫描按目标幂等写入，崩溃恢复不会重复生成结果行。
- 扫描创建时会持久化目标快照；Worker 按 `SCAN_BATCH_SIZE` 分批领取，浏览器富化使用有界队列和 `SCAN_ENRICH_WORKERS` 控制的固定数量 Worker。主动探测路径使用 `SCAN_PROBE_PATH_CONCURRENCY` 限制单目标并发，避免慢目标按路径串行拖尾。任务重试会跳过已经写入结果的目标，不再从头重扫整个项目。
- 测绘任务同样保存目标快照，按 `EXPOSURE_BATCH_SIZE` 分批、`EXPOSURE_TARGET_WORKERS` 限制目标并发；每个目标完成后持久化完成标记，Worker 异常重试会跳过已完成目标且不会重复累计进度。
- 深扫候选由数据库游标按“已确认攻击面 → 入口 → 高价值类型”顺序分批读取，不再一次加载整轮目标和结果；探测阶段按 `DEEP_PROBE_BATCH` 分批，指纹/截图按 `DEEP_GROUP_WORKERS` 限制并发。回显报文在探测阶段即落库，避免数千个 HTML 响应同时驻留内存。
- `SCAN_WORKER_SHUTDOWN_GRACE_SECONDS` 控制优雅停机等待时间：先停止领取新任务，到期后取消在途工作并把未完成任务释放回队列。
- 取消先持久化请求，排队任务立即取消；运行中任务由心跳感知并中止。
- `SCAN_WORKER_CONCURRENCY` 控制单个 Worker 进程的并发任务数。浏览器密集部署应使用更少的并发并单独部署 Worker。
- Worker 默认将 `httpx` / `httpcore` 日志级别设为 `WARNING`，可通过 `SCAN_HTTP_LOG_LEVEL` 调整；日志处理器始终移除 URL 中的凭据、查询参数和片段，避免 token 等敏感参数进入日志。
- 监控 Worker 是否存活由部署系统负责；停机时应先停止接收新任务，再等待正在运行的任务结束。

## 大结果集读取

当前 Next.js 前端不再拉取完整项目或整轮扫描/测绘结果：

- 项目摘要接口只返回目标统计、扫描轮次数量和当前运行任务；目标、扫描历史与测绘历史分别按游标分页。全局或按项目读取测绘轮次使用 `/api/exposure/page`。
- 扫描结果支持服务端存活状态、HTTP 状态码和关键词过滤；单条结果详情只附加相邻记录 ID。
- 测绘结果在写入或深扫时计算严重度、标签和检索文本。筛选、计数与分页都在服务端完成，每轮摘要的分类统计按结果修订号缓存。
- 首页测绘概览从各轮次持久化的发现数与攻击面数汇总，目标测绘摘要直接关联目标快照表，轮询不再全表统计结果或解析全部轮次配置。
- 扫描统计、测绘轮次对比都在数据库侧分批计算；CSV 使用游标分批输出，Excel 使用流式写模式与磁盘溢出临时文件，不再把整轮数据同时装入内存。
- 列表接口使用降序主键作为 `cursor`，单页最大 200 条。响应中的 `next_cursor` 为 `null` 表示没有下一页。
- Next.js 轮询在页签隐藏时暂停、请求不重叠、恢复可见时立即刷新，连续失败会指数退避。
- 删除项目或测绘轮次时会清理对应截图文件；扫描和深扫结束后也会回收未被当前结果引用的历史截图，避免磁盘持续累积孤儿文件。截图写入失败时会删除半成品且不会写入结果引用，避免页面出现失效截图。
- 旧的完整读取接口继续保留，供 `frontend/` 回滚客户端使用；新功能应使用分页接口。
- SQLite 开发/单机部署启用 WAL、`synchronous=NORMAL` 与 30 秒写锁等待；PostgreSQL 使用 `SCAN_DB_POOL_MIN` / `SCAN_DB_POOL_MAX` 控制的线程安全连接池，API 与 Worker 分别在退出时归还连接。
- 指纹规则缓存会检测规则文件的修改时间和大小，跨进程修改 `rules/custom.json` 后无需重启 Worker；自定义规则写入使用进程锁、文件锁、临时文件 `fsync` 与原子替换，避免并发写丢失或读到半截 JSON。

数据库结构由 `schema_migrations` 管理。迁移 1 建立基线并兼容历史缺列，迁移 2 增加分页/最新结果复合索引，迁移 3 回填测绘分类字段与摘要缓存，迁移 4 增加扫描目标快照并为在途任务补齐快照，迁移 5 增加测绘目标快照与完成标记并为在途测绘回填，迁移 6 回填测绘轮次的发现数与攻击面计数。迁移只执行一次，启动过程可安全重试。

## 使用流程

1. **新建项目**
2. **导入目标**：粘贴 URL（每行一个）或上传 xlsx/txt
3. **发起扫描**：全量扫描（默认）或仅存活目标（二次扫描）
   - 主动探测开关（默认开）：对规则中的特征路径发请求二次确认
   - 截图开关（默认开）：并发 4
4. **查看结果**：目标表实时状态 / 扫描记录展开详情 / 单目标证据页

## 指纹规则

`rules/*.json`，每个文件一类。规则格式（Wappalyzer 超集）：

```json
{
  "name": "WordPress",
  "category": "CMS",
  "meta": { "generator": ["WordPress\\s*([0-9.]*)\\;version:\\1"] },
  "html": ["wp-content/", "wp-includes/\\;confidence:80"],
  "headers": { "x-pingback": ".*" },
  "cookies": { "^wp-": ".*" },
  "scriptSrc": ["wp-includes/js/"],
  "js": { "window.GLOBAL_VAR": "pattern" },
  "dom": { "css selector": { "text": ["pattern"] } },
  "favicon": ["-1006320717"],
  "probe": { "/wp-login.php": ["wp-submit"] },
  "implies": ["PHP"],
  "excludes": []
}
```

- pattern 后缀 `\;confidence:N` 权重、`\;version:\1` 版本提取
- `js`/`dom` 由 Playwright 在渲染后页面上采集
- `favicon` 为 mmh3 hash（`mmh3.hash(base64.encodebytes(content))`）
- `probe` 主动请求该路径，body 命中即确认

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | /api/login | 登录并设置 HttpOnly 会话 Cookie |
| POST | /api/logout | 撤销当前会话 |
| GET | /api/session | 检查当前会话 |
| POST | /api/projects | 新建项目 |
| GET | /api/projects/{id}/summary | 项目摘要、统计和当前扫描 |
| GET | /api/projects/{id}/targets | 目标游标分页；支持 `state`、`code`、`q`、`cursor`、`limit` |
| GET | /api/projects/{id}/scans | 扫描历史游标分页 |
| GET | /api/projects/{id} | 旧版完整项目详情（仅兼容回滚前端） |
| POST | /api/projects/{id}/targets | 粘贴 URL 导入 `{urls: "..."}` |
| POST | /api/projects/{id}/targets/upload | xlsx/txt 文件导入 |
| POST | /api/projects/{id}/scans | 发起扫描 `{scope, active_probe, screenshot, concurrency}` |
| GET | /api/scans/{id}/summary | 扫描元数据与存活/失活计数 |
| GET | /api/scans/{id}/results | 扫描结果游标分页；支持 `state`、`code`、`q`、`cursor`、`limit` |
| POST | /api/scans/{id}/cancel | 取消排队中或运行中的扫描 |
| GET | /api/scans/{id} | 旧版轮次状态+全部结果（仅兼容） |
| GET | /api/scans/{id}/stats | 指纹分布统计 |
| GET | /api/results/{id} | 单条结果详情、证据和相邻结果 ID |
| GET | /api/exposure/{id}/summary | 测绘轮次摘要、分类统计与过滤选项 |
| GET | /api/exposure/{id}/results | 测绘结果游标分页；支持 `surface`、`severity`、`tag`、`code`、`q` |
| GET | /api/exposure/page | 测绘轮次游标分页；支持 `project_id`、`cursor`、`limit` |
| GET | /api/targets/{id}/exposure/summary | 单目标测绘摘要与相关轮次 |
| GET | /api/targets/{id}/exposure/results | 单目标测绘结果游标分页 |
| GET | /api/exposure/{id} | 旧版完整测绘结果（仅兼容） |
| GET | /api/targets/{id}/exposure | 旧版目标测绘结果（仅兼容） |
