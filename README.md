# QiniuLogs

七牛 CDN 日志分析 + 问题 IP 黑名单推送。

`scan` 拉取某一天的全部访问日志（流式下载、gzip 增量解压），为每个 IP 建一份精简
画像，用 **9 个行为维度**交叉打分，再以**数据漏斗**逐层收窄可疑集合，产出 JSON
报告；`push` 读报告，把标记的 IP 与域名当前 ipacl 合并后全量 PUT 上去。

**两条命令、一个报告契约 —— push 阶段不再碰日志：**

```
qiniu-logs scan  ──▶  out/scan-<day>.json  ──▶  qiniu-logs push <domain>
   (分析)                  (报告契约)                 (合并 + 全量覆盖 PUT)
```

> **文档分层**：本仓库 = 操作文档（命令 / 引擎 / API / Action）。实盘情报
> （演员表、拦截时间线、广轮转盲区、杠杆矩阵、BadToken 电池全录、待核验清单）
> 拆分在私有 companion 仓库 **QiniuLogs-intel**——新的实盘发现写那边。

## 命令

### `qiniu-logs ping`

验证 AK/SK 与 API 连通性：对第一个域名调 `log/list`。401 时打印 BadToken 排查清单。

### `qiniu-logs scan`

分析一天的日志（默认昨天，Asia/Shanghai）。逐文件打印进度，结束时写报告并输出
每个域名的漏斗 / 证据矩阵 / 原因组合 / Top flagged。

| 选项 | 说明 |
|---|---|
| `--day, -d` | `YYYY-MM-DD`（默认昨天） |
| `--domains` | 覆盖 env 域名列表（逗号/分号分隔） |
| `--threshold, -t` | 流量闸门：gate-class 请求数 ≥ 此值才进 F2/标记（默认 50） |
| `--min-score` | 风险分标记线（默认 40） |
| `--classes` | 闸门资源类别，如 `font` 或 `font,css,img`（默认 `font,css,js,img`） |
| `--subnet` | 额外把 flagged IP 聚合进 `/N` 子网（报告含 `flagged_subnets`） |
| `--out, -o` | 报告路径（默认 `out/scan-<day>.json`） |

### `qiniu-logs push <domain>`

读报告 → 取 flagged 候选 → `GET ipacl` 当前黑名单 → 合并（全量覆盖语义，cap 500）
→ 确认 → `PUT`。传播约 5–10 分钟。

| 选项 | 说明 |
|---|---|
| `--report, -r` | 报告路径（默认 `out/` 里最新的 `scan-*.json`） |
| `--min-count` | 只推 `gate_total ≥ N` 的候选 |
| `--min-score` | 只推 `score ≥ N` 的候选（默认取报告 `config.min_score`） |
| `--subnet` | 把候选 IP 折叠成 `/N` CIDR |
| `--yes, -y` | 跳过确认 |
| `--dry-run` | 只展示计划，不 PUT |

### `qiniu-logs evidence [IP]`

证据链工具。**无 IP 参数 → digest**：报告里所有域名的 flagged IP 按分数排名，
每条附域名、score/gate、命中维度和首条 reason。**带 IP 参数 → 六层证据链**：

```
[1] verdict    score/gate 对比 cutoff，命中维度数
[2] funnel     F0→F5→★ 成员路径（从 row+config 精确重算，不受 top-10 截断）+ 掉出点
[3] dimensions 每个命中维度：权重 + reason + evidence 数字（未命中的也列出）
[4] profile    class/status/referer/UA 分布 + 小时直方图（条形图）+ top paths + 首末时间
[5] combo      维度签名 + 同签名的其他 flagged IP
[6] raw proof  （--raw 默认开）重新流式拉当天日志，按前缀/CIDR 过滤该 IP 的原始行，
               用同一套分类器重算画像，与报告行逐字段 cross-check（链条的锚）
```

选项：`--report/-r`、`--domain/-d`、`--raw/--no-raw`、`--samples/-n`、`--day`。
raw 段需要有效密钥；401 时打印警告并保留 [1]–[5]。

## 分析引擎

### 流水线

```
list_logs(day, domains)
  → 逐文件 stream_lines()          # zlib 增量解压，128MB 分片不整块进内存
  → parse_line → classify → IPProfile.record   # 单遍扫描，每 IP ~1KB
  → evaluate(profile)              # 9 维度 + 加权分
  → build_funnel(...)              # 三视图交叉检查
  → report dict                    # JSON 序列化 = scan↔push 契约
```

### 请求分类词表（`classify.py`）

- **ext_class**（按 URL path）：`font`(.woff/.woff2/.ttf/.otf/.eot) / `css` / `js`(.js/.mjs) /
  `img`(jpg…ico/webp/avif…) / `doc` / `other`。**无扩展名 → doc**（SSR/干净 URL 是文档，
  这是 html-first 维度的刻意启发式）；隐藏文件（`/.htaccess`）按最后一段的点号判断。
- **referer_class**：`none`（""/"-"）/ `internal`（host ∈ 监控域名集合——blog 引用
  static.yahui.wang 的字体仍算内部，跨子域资源不是盗链）/ `external`。
- **ua_class**：`empty` / `bot` / `scraper` / `browser` / `other`，**首个命中即止**
  （bot 先于 browser：`Mozilla/5.0 (compatible; SemrushBot/…)` 是 bot 不是浏览器）。

### 九个维度（`dimensions.py`）

| id | 权重 | 行为问题 | 默认判定 |
|---|---|---|---|
| `no_html_context` | **30** | 静态资源请求没有 HTML 上下文？ | gate ≥ 10 且（doc = 0 **或** 首个静态请求**早于**首个 doc 请求——浏览器必然先拿页面） |
| `external_referer` | 20 | 外部站点 Referer 盗链？ | 静态 referer 样本 ≥ 10 且 external 占比 ≥ 50% |
| `static_dominant` | 15 | 从不浏览页面？ | total ≥ 20 且 gate 占比 ≥ 98% |
| `no_referer` | 15 | 无 Referer（直连/脚本）？ | 静态 referer 样本 ≥ 10 且 none 占比 ≥ 80% |
| `bot_ua` | 15 | bot/scraper/空 UA？ | total ≥ 10 且程序化 UA 占比 ≥ 80% |
| `single_target` | 10 | 猛打单一路径？ | gate ≥ 20 且 top path 占比 ≥ 80% |
| `burst` | 10 | 单小时爆发？ | total ≥ 30 且单小时占比 ≥ 80% |
| `probe_404` | 5 | 路径探测（404 为主）？ | total ≥ 20 且 404 占比 ≥ 50% |
| `blocked_403` | 5 | 已被拉黑仍在打边缘？ | total ≥ 10 且 403 占比 ≥ 50% |

**打分**：`score = Σ 命中维度权重`（上限 100）。
**标记**：`gate_total ≥ threshold ∧ score ≥ min_score`。没有任何单一维度能独立标记
——这是 warm-cache 真实用户的防护（见下）。

### 漏斗（`funnel.py`，三视图交叉检查）

1. **顺序漏斗 `stages`**——每层在前一层上叠加一种证据，看 IP 在哪层掉出：

   | 层 | 含义 |
   |---|---|
   | F0 | 当日所有出现过的 IP |
   | F1 | ≥ 1 次 gate-class 请求 |
   | F2 | gate ≥ threshold（流量闸门） |
   | F3 | ∩ no_html_context（无 HTML 上下文） |
   | F4 | ∩ referer 证据（none/external） |
   | F5 | ∩ bot/scraper/empty UA |
   | ★ | flagged：F2 ∧ score ≥ min_score |

2. **证据矩阵 `evidence_matrix`**——F2 集合内各维度命中数（非顺序）：浏览器 UA 的
   盗链者过不了 F5，但矩阵里照样计入 `external_referer`。
3. **原因组合 `cause_combos`**——flagged 集合的维度组合直方图（+ 示例 IP），
   直接回答"这批问题 IP 是什么原因画像"。

另有 `stage_membership`（每层按 gate 排序的 Top-10 成员）供抽查。

### 内存模型

单遍流式：日志文件从不整块驻留（zlib 增量解压 64KB chunk）；每 IP 画像 ≈ 1KB
（有界 Counter + top_paths 超 40 修剪到 20），百万独立 IP ≈ 1GB 最坏情况。
更大的日子可把收集端换成列式后端（SQLite/DuckDB/Polars），接口不变。
`--subnet 24` 在报告阶段把 flagged IP 折叠进 CIDR（推送同语义）。

### 已知误报模式与调参

- **warm-cache 用户**：回访浏览器只请求字体不请求 HTML → `no_html_context` 以
  no_doc 模式命中。防护：doc ≥ 1 时该维度还要求"静态早于文档"的**顺序**证据；
  且单维度 30 分 < min_score 40，必须叠加第二个维度才标记。
- **SPA / 小程序域名**：无扩展名路由按 doc 计 ✓；但纯 asset 域名（如 static.*）
  天然无 HTML——对这类域名调低 `--min-score` 或换 `--classes` 前先想清楚。
- **跨域子资源**：referer internal 判定用监控域名全集 ✓。
- **复刻旧版"只盯字体"**：`--classes font`。
- **收紧/放松**：`--min-score 60` / `--threshold 30`。
- **限制**：画像按域名独立建（同一 IP 在两个域名各计一次）；push 也按域名推，
  语义一致，但全局视图要跨报告合并。

## 七牛 API 事实（已核验）

| 项 | 值 |
|---|---|
| 日志列表 | `POST https://fusion.qiniuapi.com/v2/tune/log/list`，body `{"day":"yyyy-MM-dd","domains":"a;b"}`（domains 是**分号拼接的字符串**，数组会 400） |
| 列表响应 | `{"code":200,"error":"","data":{domain:[{name,size,mtime,url,md5,domain}]}}` |
| 日志文件 | 按小时 gz（128MB 分片），延迟 ~6h，保留 30 天；下载 URL 自带 `e=`/`token=` 签名会过期 |
| 日志格式 | 11 字段：`ClientIP HitMiss ResponseTime [Time] "Method URL Protocol" StatusCode TrafficSize "Referer" "UserAgent"`；URL 为绝对地址；被拉黑 IP 仍以 403 出现在日志里 |
| QBox 签名（fusion） | `data = "{path}[?query]\n"`；**JSON body 不参与签名**（只有 form-urlencoded 参与）；`token = urlsafe_b64(HMAC-SHA1(data, SK))`；头 `QBox {AK}:{token}` |
| Qiniu 签名（api.qiniu.com） | `data = "{method} {path}[?query]\nHost: {host}"` + `\nContent-Type: {ct}`（有 body 时）+ `\nX-Qiniu-Date: {stamp}`（发送时）+ `\n\n` + body（非 octet-stream）；头 `Qiniu {AK}:{token}`；X-Qiniu-Date 时钟偏移 ≤ 30s |
| SDK 对照 | 与 `qiniu/python-sdk` `auth.py` 的 `token_of_request` / `QiniuMacAuth.token_of_request` 逐字节一致（真实密钥验证） |
| ipacl 写 | `PUT https://api.qiniu.com/domain/{domain}/ipacl`，body `{"ipACLType":"black","ipACLValues":[…]}`，≤ 500 条，**全量覆盖**，~5–10 分钟传播（2026-12-21 实推验证：9/9 域名 `{"code":200}` + 回读一致） |
| ipacl 读 | **无专用 GET 路由**——`GET /domain/{d}/ipacl` → Go 路由器明文 404（2026-12-19 实盘：已配置时也 404）。当前值在 `GET /domain/{d}` detail → `ipACL` 块；IPv6 CIDR 条目合法（线上已有 `240e:…::/64`） |
| referer 防盗链 | detail → `referer` 块：`{"refererType":"white","refererValues":[…],"nullReferer":false}`。static = 白名单闸门（空/外部 referer → openresty HTML 403）；blog = `nullReferer:true` 全开 |

## 安装与配置

```bash
uv sync                      # 创建 .venv + 安装
cp .env.example .env         # 填密钥与域名
uv run qiniu-logs ping       # 验证
```

| 变量 | 说明 |
|---|---|
| `QINIU_ACCESS_KEY` / `QINIU_SECRET_KEY` | 开发者中心密钥（读取时 strip，防尾部空白毁签名） |
| `QINIU_DOMAINS` | 监控域名，逗号/分号/空白分隔 |
| `QINIU_THRESHOLD` | 流量闸门（默认 50） |
| `QINIU_MIN_SCORE` | 风险分标记线（默认 40） |
| `QINIU_GATE_CLASSES` | 闸门资源类别（默认 `font,css,js,img`） |
| `QINIU_OUT_DIR` | 报告目录（默认 `out`） |

CLI 选项优先于 env；env 优先于 `.env` 默认。

## 使用示例

```bash
# 全量分析昨天（9 个域名），报告写 out/scan-2026-12-18.json
uv run qiniu-logs scan

# 只盯字体（旧脚本行为），闸门降到 30，另看 /24 聚合
uv run qiniu-logs scan --classes font --threshold 30 --subnet 24

# 看计划不推送
uv run qiniu-logs push blog.yahui.wang --dry-run

# 正式推送（确认名单 + 追加候选，全量覆盖 PUT）
uv run qiniu-logs push blog.yahui.wang

# 证据链：先看全部 flagged 排名，再深挖单个 IP（raw 段重拉原始日志行做交叉验证）
uv run qiniu-logs evidence
uv run qiniu-logs evidence 1.2.3.4 --domain blog.yahui.wang

# 无密钥演练：真实资源路径的合成数据 → 全管线 → planted-IP 记分卡
uv run python tools/rehearse.py --day 2026-12-18

# 群体级原始探针（不进报告、不依赖 flagged 行）：
#   无 filter → 全天 census；filter 含 "/" → CIDR；否则 → 前缀
#   输出：状态/字节/UA 类/UA 字符串/referer/小时表/路径/子网家族 census/地址带/top 地址；
#   过滤模式追加 403 覆盖率 + 零 403 泄漏名单
uv run python tools/probe.py 2026-12-20 blog.yahui.wang
uv run python tools/probe.py 2026-12-20 blog.yahui.wang "240e:946:6002:200::/64"

# 统一推送（盲区条目 + 报告 flagged + current 三者并集，逐域 PUT + 回读验证）
uv run python tools/push_all.py                 # dry-run：全部域名的计划
uv run python tools/push_all.py --go            # 实推
uv run python tools/push_all.py --go --subnet 64 --report out/scan-2026-12-21.json
```

`scan` 控制台输出（节选）：

```
════ blog.yahui.wang ════
files=24 (fail 0)  lines=48213 (parse-fail 12)  requests=48201  gate=9120  bytes=812.4 MB  ips=1342
funnel:
  F0  all IPs observed                          1342 IPs      48201 req  812.4 MB
  F1  ≥1 gate-class request                      873 IPs  (-34.9%)   45120 req  801.2 MB
  F2  gate ≥ 50                                  14 IPs  (-98.4%)    1980 req  210.3 MB
  F3  ∩ no HTML/doc context                       6 IPs  (-57.1%)   1520 req  198.1 MB
  F4  ∩ referer evidence (none/external)          5 IPs  (-16.7%)   1490 req  196.8 MB
  F5  ∩ bot/scraper/empty UA                      4 IPs  (-20.0%)   1410 req  190.2 MB
  ★   flagged: gate ≥ 50 ∧ score ≥ 40             5 IPs         1780 req  201.9 MB
  evidence among F2: no_html_context=6  external_referer=2  bot_ua=4  single_target=3  ...
  combo no_html_context+no_referer+bot_ua ×3 (e.g. 1.2.3.4)
  top flagged:
            1.2.3.4  score=85   gate=120    doc=0    [no_html_context, static_dominant, no_referer, bot_ua]
```

`push` 输出（节选）：

```
report    : out/scan-2026-12-18.json (day=2026-12-18)
domain    : blog.yahui.wang   filters: min_count=None min_score=40 subnet=None
current   : 12 entries
candidates: 5
to add    : 3
  + 1.2.3.4                  score=85   gate=120    [no_html_context, static_dominant, no_referer]
  + 5.6.7.8                  score=75   gate=60     [no_html_context, external_referer, bot_ua]
final     : 15 entries
? PUT 15 entries to blog.yahui.wang? [y/n]
pushed: {"code":200,...}
```

## cron

```cron
# 每天 09:30（日志延迟 ~6h，昨日数据已齐）：scan 后推两个域名
30 9 * * * cd /path/to/QiniuLogs && uv run qiniu-logs scan && \
  uv run qiniu-logs push blog.yahui.wang -y && \
  uv run qiniu-logs push www.yahui.wang -y >> out/cron.log 2>&1
```

## 项目结构

```
src/qiniu_logs/
  auth.py        # QBox + Qiniu 签名（与官方 SDK 对照验证）
  client.py      # FusionClient(list/stream) + DomainClient(ipacl) + 错误包装
  logparse.py    # 11 字段日志行解析（严格正则 + 宽松兜底；ts/path_class 惰性缓存）
  classify.py    # ext/referer/ua 三个分类器（维度词表）
  profile.py     # IPProfile 单遍聚合 + subnet 折叠
  dimensions.py  # AnalysisConfig + 9 维度 evaluate + 加权分
  funnel.py      # stages / evidence_matrix / cause_combos / stage_membership
  analyze.py     # scan_day 编排 → 报告 dict
  evidence.py    # 证据链渲染 + raw_scan/cross_check（原始行 ↔ 报告行锚定）
  blacklist.py   # ipacl 归一化/去重/合并（cap 500）/响应提取
  config.py      # Settings（.env + CLI 覆盖）
  cli.py         # ping / scan / push / evidence（+ finalize_report 契约元数据）
tests/           # 75 个测试（签名向量、解析、分类、画像、维度、漏斗、端到端、证据链、ipacl 合并）
tools/
  rehearse.py    # 无密钥演练：真实资源路径合成数据 → scan → 记分卡 → 证据链
  probe.py       # 群体级原始探针：census / CIDR / 前缀过滤（报告之外的第三视角，见下）
  push_all.py    # 统一推送：blocklist.txt ∪ 报告 flagged ∪ current → 逐域 PUT + 回读 verify
out/             # scan-<day>.json 报告 + probes/ 原始探针输出（gitignored）
blocklist.txt    # 仓库根：34 条目标黑名单（纯 payload，push_all.py 的输入）
```

## GitHub Action（每小时自动 拉取→分析→配置）

`.github/workflows/blacklist.yml`（全文即此文件）：每小时 cron（UTC 整点）+
`workflow_dispatch`（`day` 输入可指定扫描日，空 = 今天）。secrets 三个：
`QINIU_ACCESS_KEY` / `QINIU_SECRET_KEY` / `QINIU_DOMAINS`，经 job 级 `env:` 注入
（`Settings.load` 直读环境变量，runner 上无需 `.env` 文件）。

```yaml
name: qiniu-blacklist

on:
  schedule:
    - cron: "0 * * * *" # hourly (GitHub cron is UTC)
  workflow_dispatch:
    inputs:
      day:
        description: "Scan day YYYY-MM-DD (Asia/Shanghai); empty = today (progressive window)"
        required: false
        type: string

# One scan+push at a time: an overlapping run would race the per-domain
# GET -> merge -> full-overwrite PUT (last writer wins could drop entries).
concurrency:
  group: qiniu-blacklist
  cancel-in-progress: false

permissions:
  contents: read

env:
  QINIU_ACCESS_KEY: ${{ secrets.QINIU_ACCESS_KEY }}
  QINIU_SECRET_KEY: ${{ secrets.QINIU_SECRET_KEY }}
  QINIU_DOMAINS: ${{ secrets.QINIU_DOMAINS }}

jobs:
  sync:
    runs-on: ubuntu-latest
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@v4

      - uses: astral-sh/setup-uv@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: uv sync --frozen

      # Single source of truth for the day: scan writes out/scan-<DAY>.json,
      # push reads the same name (schedule runs have no input -> today).
      - name: Compute scan day (Asia/Shanghai)
        id: day
        run: |
          DAY="${{ inputs.day }}"
          [ -n "$DAY" ] || DAY="$(TZ=Asia/Shanghai date +%F)"
          echo "value=$DAY" >> "$GITHUB_OUTPUT"
          echo "scan day: $DAY"

      - name: Scan
        run: uv run qiniu-logs scan --day "${{ steps.day.outputs.value }}"

      # Incremental by construction: push_all GETs each domain's live ipacl,
      # merges current U targets U report-flagged (subnet-folded), PUTs only
      # the union, and re-GETs to verify. No added entries -> no PUT.
      - name: Merge-push
        run: |
          uv run python tools/push_all.py --go --subnet 64 \
            --report "out/scan-${{ steps.day.outputs.value }}.json"
```

设计注记：① 每小时重扫会重复下载当天已落盘文件——`log/list` 每文件带 md5，
**增量跳过（md5 状态文件）是下一个优化**；② 日志延迟 ~6h："今天"是渐进窗口、
昨天会收敛——代价是每天最后 ~2 小时（翻日才落盘）不再被扫到，全天活跃的农场
不受影响；③ 盲区条目靠 blocklist.txt 人工维护（或 v3 聚合引擎自动化）；
④ 无新增 → 不 PUT（不刷 modifyAt）；⑤ **scan 与 push 的 DAY 必须一致**——
`scan` 默认昨天（Asia/Shanghai），若 push 引用 `date +%F`（今天）会在第一次
cron 就 FileNotFoundError，故 DAY 单点计算、两处同名引用。

**增量语义验证（2026-12-21，blog 域 dry-run）**：ipacl PUT 是**全量覆盖**
（max 500）——增量安全性全在 merge 层：`push_all.py` 每域先 GET 现网 ipacl
（404 → 空），`merge_blacklist` 取并集，PUT 的永远是 `current ∪ added`：

| 场景 | current | added | final |
|---|---|---|---|
| A blocklist.txt 原样（无报告） | 34 | 0 | 34 |
| B +1 条新 IP `20.226.92.40` | 34 | 1 | 35 |
| C 12-20 报告（56 flagged）+ `--subnet 64` | 34 | 0 | 34 |
| D 同报告不折叠 | 34 | 55 | 89 |

C vs D 是 `--subnet 64` 的承重证据：merge 去重是**字符串精确**、不含子网包含
判断，不折叠时 55 个农场 #1 单地址（`::2c` 等）会被当新条目重复加进已被
`::/64` 覆盖的现网——功能冗余、只涨列表还吃 500 上限；折叠后归一为 `/64` →
added=0。v4 遇 prefix 64 → `subnet_of` 返回 None → 回退单 IP（精确、无害）。
56 = 55 农场地址 + 归档者（已在现网）。子网包含判断留给 v3。

## 测试

```bash
uv run pytest -q        # 75 passed
```