# Project Discovery Strategy

Load this reference ONLY during Pre-Phase Step 0 (target selection). Do NOT load during later phases.

## Target Conditions

- **Source**: Gitee (gitee.com) — **Java projects only**（PHP Joern完全不支持，直接排除）
- **Stars**: 400~3000（上限不是很限制，但目标是易出web漏洞的项目）
- **Hard minimum**: watch + fork + star 总数 >= 500（保底要求，不够直接跳过）
- **Activity**: 近两年有git提交记录，≥3 commits spanning ≥6 months
- **Not in** `readed.txt`（已有项目不重复）
- **Decision**: 2分钟内确认目标

## Abort & Warning Signals

### RED — Hard Abort

| Signal | Verdict |
|--------|---------|
| Spring Security / @PreAuthorize | **ABORT** — 声明式权限，CPG data flow near zero |
| Sa-Token | **ABORT** — 新版Spring Boot + 注解驱动，架构规范，认证绕过极少 |
| Pure MyBatis/JPA parameterized-only | **ABORT** — no string-concat SQL |
| Single-commit "upload and abandon" | **ABORT** — no maintainer engagement |

### YELLOW — Warning (proceed but note)

| Signal | Verdict |
|--------|---------|
| Shiro | **WARNING** — 检查web.xml是否有ShiroFilter；若仅用于session+@RequiresPermissions注解，端点无注解部分仍不受保护，可以继续 |
| >10 Maven modules | **WARNING** — 模块多但非微服务架构仍可审计；CPG质量可能下降但盲点审计可补偿 |
| Fastjson 1.x | **PRIORITY** — 反序列化RCE高发区，提高优先级 |

## Priority Target Types

| Type | Why |
|------|-----|
| OA协同办公 | Rich in file upload, workflow engine, expression eval |
| ERP进销存 | Dynamic SQL, report engines |
| CMS内容管理 | Template rendering, dynamic content |
| 低代码/零代码平台 | Dynamic SQL, expression calculation, template rendering |
| BBS论坛/问卷/博客 | File upload, rich text → XSS but low value |
| 医疗系统 | Data export, report generation |

## High-Yield Technical Signals

| Signal | Attack Surface |
|--------|---------------|
| Self-written Filter/Servlet auth | DIY AuthFilter = bypass goldmine |
| Raw JDBC Statement.execute* | SQL injection high yield |
| Self-written ORM (not MyBatis/JPA) | Incomplete parameterization |
| Old JSP/Servlet (no Spring Security) | Manual auth per Filter |
| Fastjson 1.x + JSON input | Deserialization RCE |
| Expression engine (SpEL/OGNL/MVEL/JEXL) | Expression injection |
| CMS/low-code platform | Multiple dynamic evaluation paths |

## Discovery Method — Gitee API Primary

**Rationale**: WebSearch 对 Gitee 索引极差，返回的多是用户主页/GitHub镜像/star列表而非项目仓库。改用 Gitee API 直接搜索。

### Step 1: Gitee API 搜索候选

```bash
# 直接搜索关键词，按star排序，取top 50
curl -s "https://gitee.com/api/v5/search/repositories?q=<关键词>&sort=stars_count&order=desc&per_page=50" | \
  python3 -c "
import sys,json
for r in json.load(sys.stdin):
    s=r.get('stargazers_count',0)
    f=r.get('forks_count',0)
    w=r.get('watchers_count',0)
    total=s+f+w
    if 500 <= total <= 8000:
        print(f'total={total} s={s} f={f} w={w} lang={r.get(\"language\",\"\")} name={r.get(\"full_name\",\"\")} upd={r.get(\"updated_at\",\"\")[:10]} desc={r.get(\"description\",\"\")[:80]}')
"
```

### Step 2: 多关键词并行搜索

按优先级搜索（每次API调用用不同关键词）：
1. `ERP` `进销存` `OA` `办公` `CMS`
2. `低代码` `BBS` `论坛` `问卷` `考试`
3. `JFinal` `Nutz` `自研ORM` `医院` `博客`

### Step 3: 验证候选

```bash
# 验证确切star数
curl -s "https://gitee.com/api/v5/repos/<owner>/<repo>" | python3 -c "
import sys,json
d=json.load(sys.stdin)
s=d.get('stargazers_count',0); f=d.get('forks_count',0); w=d.get('watchers_count',0)
print(f'stars={s} forks={f} watches={w} total={s+f+w} lang={d.get(\"language\",\"\")} updated={d.get(\"updated_at\",\"\")}')
print(f'desc={d.get(\"description\",\"\")}')
"
```

### Step 4: Clone & Verify Activity

```bash
git clone --depth 1 https://gitee.com/<owner>/<repo>.git ./repo/<name>
cd ./repo/<name>
git log --format="%ci" | head -1   # latest commit date
git log --format="%ci" | tail -1   # first commit date
git log --oneline | wc -l           # commit count
```

### Step 5: Fallback — WebSearch

仅当 Gitee API 全部限流时，才用 WebSearch 搜 `<项目类型> site:gitee.com` 作为补充。WebSearch 结果仍需通过 API 验证 star 数。

### Decision Gate

- API 返回空/限流 → 等30s换关键词重试
- 候选 total < 500 → 跳过
- 候选在 readed.txt → 跳过
- Clone 成功 + 3+ commits + 跨度≥6月 → 进入 Pre-Phase Triage
- WebSearch 回退：最多2次搜索，API恢复后验证

## Pre-Phase Triage Sequence

1. Git date + commit count → 2. Fastjson version → 3. Security framework (Shiro→check web.xml) → 4. readed.txt → 5. CVE count

Check these BEFORE any deep analysis.
