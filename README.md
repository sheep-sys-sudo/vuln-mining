# Vuln-Mining

> **CPG-Driven Automated Java Vulnerability Discovery Pipeline**
>
> English | [中文](#chinese)

---

<a id="english"></a>

## Overview

Vuln-Mining is an **automated vulnerability mining framework** for Java web applications. It orchestrates [Joern](https://joern.io/)'s Code Property Graph (CPG) analysis, an on-demand knowledge base, and a gated multi-phase pipeline to systematically discover exploitable vulnerabilities — SQL injection, deserialization, expression injection, command injection, JNDI injection, JDBC URL attacks, file operations, auth bypass, and component CVEs.

Unlike one-shot scanners, Vuln-Mining implements a **triage-driven pipeline** that adapts depth to target complexity, and a **blind spot audit** mechanism that catches vulnerabilities CPG data flows might miss.

## Core Design Logic

### 1. Dual-Track Parallel Execution

```
Track A (Main Agent) ─── Pre-Phase → Phase 1 → Phase 2 → Phase 3 → Phase 4 → Phase 5
                              ║
Track B (Background)  ───────╨── Docker environment setup (parallel)
```

Track A drives the audit pipeline. Track B builds the Docker verification environment in the background — by Phase 5, it must be ready for PoC confirmation. The two tracks converge at verification.

### 2. Triage-Driven Mode Selection

A 5-minute grep-based triage produces a score that selects the pipeline depth:

| Score | Mode | Scope |
|-------|------|-------|
| ≥ 60 | **DEEP_DIVE** | Full 6-phase, all enhanced queries |
| 40–59 | **STANDARD** | Full pipeline, core queries only |
| 15–39 | **FAST_TRACK** | CPG + Phase 1–2 + quick auth |
| < 15 | **ABORT** | Move to next target |

RED signals (Spring Security, Shiro, `@PreAuthorize`, Sa-Token) abort immediately — these frameworks have near-impenetrable auth layers.

### 3. Knowledge Dispatch (On-Demand Loading)

Knowledge modules are **not** loaded all at once. Phase 2 produces a `sinks-inventory.json` that determines which modules Phase 3 loads:

```
sinks-inventory.json
  ├── sql-injection found     → load knowledge/sql-injection.md
  ├── deserialization found   → load knowledge/deserialization.md
  ├── expression-injection    → load knowledge/expression-injection.md
  └── ...                      → dispatch per category
```

Each module is a **judgment manual**: trigger pattern → confirmation checklist → code pattern recognition → exploitability assessment.

### 4. Phase Gates (Quality Control)

```
[Gate: Pre → P1]  CPG quality ≥ 60%? Triage score? CVE scan done?
[Gate: P2 → P3]  Sources found? Flows extracted? Blind spot gap computed?
[Gate: P4 → P5]  Each finding re-read? HTTP-reachable? Auth bypass confirmed?
```

Gates prevent garbage-in-garbage-out. If CPG has < 40% external types, proceed. If > 60%, regenerate with `--fetch-dependencies`. If 0 data flows found, skip flow analysis and go directly to Phase 4 blind spot audit.

### 5. Blind Spot Audit (Phase 4)

CPG data flows are powerful but not exhaustive. Blind spots include sinks the CPG didn't trace to any source. Phase 4 addresses this:

1. **Sink triage** — classify sinks by HTTP reachability (HTTP / CLI / internal)
2. **CPG-first** — for each HTTP sink, run caller analysis, argument source tracing, sanitizer detection
3. **Manual audit** — only after CPG is exhausted, read source files for context
4. **Findings** → `findings.json` with `"via": "blind-spot-audit"`
5. **Uncertain RCE** → `sheep.md` (max 3 items for human review)

### 6. CPG-First, Manual-Second

```
CPG queries → sources.json → baseline.json → sinks-inventory.json
                                                   ↓
                                          knowledge dispatch → findings.json
                                                   ↓
                                          blind spot audit (sinks with no flow)
                                                   ↓
                                          manual verification (only when necessary)
```

CPG traces 20+ files in seconds — always exhaust it before reading source code manually.

## Architecture

```
vuln-mining/
├── knowledge/          # Vulnerability knowledge modules (on-demand dispatch)
│   ├── sql-injection.md
│   ├── deserialization.md
│   ├── expression-injection.md
│   ├── command-injection.md
│   ├── jndi-injection.md
│   ├── jdbc-attack.md
│   ├── file-operations.md
│   ├── auth-bypass.md
│   ├── component-cve.md
│   └── ghost-byte.md
├── queries/            # Joern CPG query templates (.sc)
│   ├── sources.sc.tmpl
│   ├── sinks.sc.tmpl
│   ├── dataflow.sc.tmpl
│   ├── sink-triage.sc.tmpl
│   └── validate.sc.tmpl
├── references/         # Supporting documentation
│   ├── pipeline-phases.md          # Phase-by-phase execution guide
│   ├── triage-matrix.md            # Scoring criteria
│   ├── cpg-query-reference.md      # DSL syntax & source/sink catalog
│   ├── code-insight-queries.md     # Enhanced queries (EQ-1~4)
│   ├── cnvd-report-template.md     # Report template
│   ├── SEVERITY_RATING.md          # Severity classification
│   ├── component-cve-rules.yaml    # ~90 CVE rules
│   ├── waf-bypass-checklist.md     # WAF evasion patterns
│   ├── project-discovery.md        # Target selection
│   ├── docker-setup.md             # Docker env for PoC
│   ├── auth-bypass-guide.md        # Deep auth bypass reference
│   └── jdbc-attack-guide.md        # Deep JDBC attack reference
├── scripts/           # Automation scripts
│   ├── triage_scorer.py            # Automated triage scoring
│   └── extract_json.py             # Joern output → JSON extraction
└── SKILL.md           # Workflow definition (Claude Code skill)
```

## Supported Vulnerability Types

| Category | CWE | Knowledge Module |
|----------|-----|-----------------|
| SQL Injection | CWE-89 | `knowledge/sql-injection.md` |
| Deserialization | CWE-502 | `knowledge/deserialization.md` |
| Expression Injection | CWE-94 | `knowledge/expression-injection.md` |
| Command Injection | CWE-78 | `knowledge/command-injection.md` |
| JNDI Injection | CWE-917 | `knowledge/jndi-injection.md` |
| JDBC URL Attack | CWE-73 | `knowledge/jdbc-attack.md` |
| File Operations | CWE-22/434 | `knowledge/file-operations.md` |
| Auth Bypass | CWE-287 | `knowledge/auth-bypass.md` |
| Ghost Byte | N/A | `knowledge/ghost-byte.md` |
| Component CVE | Various | `knowledge/component-cve.md` |

## Getting Started

```bash
# Prerequisites: Joern CLI installed (https://joern.io/)
# Target: a Java project with Maven or Gradle

# 1. Triage the target
python scripts/triage_scorer.py <project-path> --json

# 2. Generate CPG
javasrc2cpg <project-path> -J-Xmx8092m \
  --output result/<project>/joern/cpg.bin \
  --fetch-dependencies --enable-file-content

# 3. Run Phase 1-2 (sources → flows → sinks)
# 4. Dispatch knowledge modules per sink categories
# 5. Blind spot audit
# 6. Verify & report
```

See [SKILL.md](SKILL.md) for the full execution manifest and [references/pipeline-phases.md](references/pipeline-phases.md) for phase details.

## License

MIT

---

<a id="chinese"></a>

## 概述

Vuln-Mining 是一个面向 Java Web 应用的**自动化漏洞挖掘框架**。它基于 Joern 的 Code Property Graph (CPG) 分析、按需加载的知识库、以及带门控的多阶段流水线，系统化地发现可被利用的漏洞。

## 核心设计逻辑

### 1. 双轨并行执行

```
Track A（主代理）─── 前置阶段 → 阶段1 → 阶段2 → 阶段3 → 阶段4 → 阶段5
                            ║
Track B（后台）  ───────────╨── Docker 环境搭建（并行）
```

Track A 驱动审计流水线，Track B 在后台构建 Docker 验证环境，两轨在验证阶段汇合。

### 2. 分类驱动的模式选择

5 分钟 grep 分类生成评分，自动选择流水线深度：

| 评分 | 模式 | 范围 |
|------|------|------|
| ≥ 60 | **深度审计** | 全 6 阶段 + 所有增强查询 |
| 40–59 | **标准审计** | 全流水线 + 核心查询 |
| 15–39 | **快速扫描** | CPG + 阶段1–2 + 快速认证审计 |
| < 15 | **放弃** | 转下一个目标 |

RED 信号（Spring Security、Shiro、`@PreAuthorize`、Sa-Token）直接终止——这些框架的认证层几乎不可绕过。

### 3. 知识调度（按需加载）

知识模块**不会全部加载**。阶段 2 生成 `sinks-inventory.json`，决定阶段 3 加载哪些模块。每个模块是一个**判断手册**：触发模式 → 确认清单 → 代码模式识别 → 可利用性评估。

### 4. 阶段门控

```
[门控: 前置→P1] CPG 质量 ≥ 60%？分类评分？CVE 扫描完成？
[门控: P2→P3]  找到 Source？提取到数据流？盲区缺口计算？
[门控: P4→P5]  每个发现重新验证？HTTP 可达？认证绕过确认？
```

门控防止"垃圾进垃圾出"。

### 5. 盲区审计（阶段 4）

CPG 数据流虽强但不穷尽。盲区包括 CPG 未追踪到任何 source 的 sink。阶段 4 专门处理这一缺口：

1. **Sink 分类** — 按 HTTP 可达性分类
2. **CPG 优先** — 对每个 HTTP sink 进行调用者分析、参数溯源、防护检测
3. **手动审计** — 仅在 CPG 穷尽后阅读源码
4. **发现输出** → `findings.json`（标记 `"via": "blind-spot-audit"`）
5. **不确定性 RCE** → `sheep.md`（最多 3 条供人工复核）

### 6. CPG 优先，手工其次

CPG 能在数秒内追踪 20+ 个文件——始终在手动阅读代码前穷尽 CPG 能力。

## 项目结构

```
vuln-mining/
├── knowledge/          # 漏洞知识模块（按需调度）
├── queries/            # Joern CPG 查询模板 (.sc)
├── references/         # 参考文档集
├── scripts/           # 自动化脚本
└── SKILL.md           # 工作流定义
```

## 支持的漏洞类型

| 类别 | CWE | 知识模块 |
|------|-----|---------|
| SQL 注入 | CWE-89 | `knowledge/sql-injection.md` |
| 反序列化 | CWE-502 | `knowledge/deserialization.md` |
| 表达式注入 | CWE-94 | `knowledge/expression-injection.md` |
| 命令注入 | CWE-78 | `knowledge/command-injection.md` |
| JNDI 注入 | CWE-917 | `knowledge/jndi-injection.md` |
| JDBC URL 攻击 | CWE-73 | `knowledge/jdbc-attack.md` |
| 文件操作 | CWE-22/434 | `knowledge/file-operations.md` |
| 认证绕过 | CWE-287 | `knowledge/auth-bypass.md` |
| 幽灵字节 | — | `knowledge/ghost-byte.md` |
| 组件 CVE | 多种 | `knowledge/component-cve.md` |

## 快速开始

```bash
# 前提：安装 Joern CLI (https://joern.io/)
# 目标：一个 Maven 或 Gradle 构建的 Java 项目

# 1. 分类评分
python scripts/triage_scorer.py <project-path> --json

# 2. 生成 CPG
javasrc2cpg <project-path> -J-Xmx8092m \
  --output result/<project>/joern/cpg.bin \
  --fetch-dependencies --enable-file-content

# 3. 运行阶段 1-2（sources → flows → sinks）
# 4. 按 sink 类别调度知识模块
# 5. 盲区审计
# 6. 验证与报告
```

完整执行清单见 [SKILL.md](SKILL.md)，阶段详情见 [references/pipeline-phases.md](references/pipeline-phases.md)。
