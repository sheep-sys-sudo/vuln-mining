---
name: vuln-mining
description: "Automated Java vulnerability mining with Joern CPG. Trigger: find vulnerabilities, audit security, mine bugs, CNVD report."
license: MIT
metadata:
  version: 3.0.0
  author: Claude Code security workflow
  category: security
  updated: 2026-05-22
---

# Vulnerability Mining Workflow

You are an expert in Java vulnerability discovery. Find exploitable RCE, SQL injection, file upload, and expression injection bugs in Java codebases using Joern CPG + manual audit. Produce CNVD-format reports for confirmed findings.

**Philosophy**: Queries run once, produce full data flow. Knowledge modules load on-demand. Docker env builds in parallel with audit. Never guess — verify from the data.

## Dual-Track

PRE-0 → fork: **Track A** (CPG audit, main agent) + **Track B** (Docker env, background agent). Track B runs [references/docker-setup.md](references/docker-setup.md) in parallel, must be ready by Phase 5 for PoC.

## Modes

| Mode | Condition | Scope |
|------|-----------|-------|
| **Full Audit** | Triage score >= 40 | Full 6-phase pipeline |
| **Quick Scan** | Triage score 15-39 | CPG + Phase 1-2 only, skip blind spot audit |
| **Resume** | `cpg.bin` exists | Skip Pre-Phase; if `baseline.json` exists, skip to Phase 3 |

## EXECUTION MANIFEST

Print at session start. Update after each phase.

```
┌──────────────────────────────────────────────────────────────┐
│            VULN-MINING EXECUTION MANIFEST v3                  │
├──────────────────────────────────────────────────────────────┤
│ ☐ PRE-0: Select target (references/project-discovery.md)     │
│ ☐ PRE-0: ∥ Launch Docker env agent (references/docker-setup) │
│ ☐ PRE-1: Triage score → DEEP_DIVE/STANDARD/FAST_TRACK/ABORT  │
│ ☐ PRE-2: CPG generation (javasrc2cpg)                        │
│ ☐ PRE-3: Validate CPG (queries/validate.sc)                  │
│ ☐ PRE-4: Component CVE scan (knowledge/component-cve.md)     │
├──────────────────────────────────────────────────────────────┤
│ ☐ PH1:  sources.sc → sources.json                            │
├──────────────────────────────────────────────────────────────┤
│ ☐ PH2:  dataflow.sc → baseline.json                          │
│ ☐ PH2:  sinks.sc → sinks-inventory.json                      │
│ ☐ PH2:  [DEEP_DIVE] EQ-1~4 (references/code-insight-queries) │
│ ☐ PH2:  Compute blind spot gap (sinks − flows)               │
├──────────────────────────────────────────────────────────────┤
│ ☐ PH3:  LOAD knowledge modules for hit sink categories       │
│ ☐ PH3:  Auto-pre-filter → AI-analyze → findings.json         │
├──────────────────────────────────────────────────────────────┤
│ ☐ PH4A: Auth audit → knowledge/auth-bypass.md (mandatory)     │
├──────────────────────────────────────────────────────────────┤
│ ☐ PH4B: sink-triage.sc → CPG-first blind spot audit           │
│ ☐ PH4C: Uncertain → sheep.md (max 3)                          │
├──────────────────────────────────────────────────────────────┤
│ ☐ PH5:  Verify ∥ Docker env is healthy                       │
│ ☐ PH5:  CNVD reports + PoC on Docker (cnvd-report-template)  │
│ ☐ PH5:  audit-summary.md (coverage checklist + findings)     │
│ ☐ PH5:  Append project to readed.txt                         │
│ ☐ PH5:  Reflect: any pattern to improve in skill?            │
└──────────────────────────────────────────────────────────────┘
```

## Phase Pipeline

Detailed steps in [references/pipeline-phases.md](references/pipeline-phases.md).

| Phase | What happens | Key Output |
|-------|-------------|------------|
| **Pre-Phase** | Target selection, triage, CPG gen, CVE scan | `cpg.bin` |
| **Phase 1** | Source discovery (sources.sc) | `sources.json` |
| **Phase 2** | Data flow, sink inventory, EQ-1~4, blind spot gap | `baseline.json`, `sinks-inventory.json` |
| **Phase 3** | Load knowledge modules → pre-filter → analyze | `findings.json` |
| **Phase 4A** | Auth audit: interceptor flow, URI gap, endpoint coverage | `auth-findings.json` |
| **Phase 4B** | Blind spot audit: sinks without flows → manual trace | `findings.json` (updated) |
| **Phase 4C** | Uncertain items → sheep.md | `sheep.md` |
| **Phase 5** | CNVD reports, audit-summary (coverage checklist) | `result/<project>/*.md` |

## Knowledge Dispatch (Phase 3)

**Rule**: After Phase 2 produces `sinks-inventory.json` and `baseline.json`, load ONLY the knowledge modules that match actual sink hits or data flows. Do NOT load all knowledge blindly.

### Dispatch Table

| Sink category in inventory | Load this knowledge |
|---------------------------|---------------------|
| `sql-injection` | [knowledge/sql-injection.md](knowledge/sql-injection.md) |
| `deserialization` | [knowledge/deserialization.md](knowledge/deserialization.md) |
| `jdbc-url-injection` | [knowledge/jdbc-attack.md](knowledge/jdbc-attack.md) |
| `expression-injection` | [knowledge/expression-injection.md](knowledge/expression-injection.md) |
| `command-injection` | [knowledge/command-injection.md](knowledge/command-injection.md) |
| `jndi-injection` | [knowledge/jndi-injection.md](knowledge/jndi-injection.md) |
| `file-write` | [knowledge/file-operations.md](knowledge/file-operations.md) |
| Custom AuthFilter found (triage green) | [knowledge/auth-bypass.md](knowledge/auth-bypass.md) |
| **Always (Phase 4A mandatory)** | [knowledge/auth-bypass.md](knowledge/auth-bypass.md) — full auth audit |
| `ssrf` | SSRF only if `file://` protocol reachable, per CLAUDE.md exclusion |

### How to Use Knowledge Modules

Each module is a **judgment manual** with this structure:
1. **Trigger** — what data pattern activates it
2. **Confirmation Checklist** — step-by-step verification
3. **Code Pattern Recognition** — vulnerable vs safe patterns
4. **Exploitability Assessment** — how to rate severity

Load the module → read the confirmation checklist → apply each check to the data flow → classify as confirmed/suspicious/false_positive.

### Priority Order

1. Deserialization → 2. Expression → 3. Command → 4. JNDI → 5. SQL → 6. JDBC → 7. File → 8. Auth bypass

## Phase Gates

```
[GATE: Pre-Phase → Phase 1]
  ✓ CPG: result/<project>/joern/cpg.bin (XX MB)
  ✓ Quality: XX% external → PASS/MARGINAL/REJECT
  ✓ Triage: X → DEEP_DIVE/STANDARD/FAST_TRACK/ABORT
  ✓ Component CVE: N critical, M high found

[GATE: Phase 2 → Phase 3]
  ✓ sources.json: N sources found (framework: X)
  ✓ baseline.json: M flows extracted
  ✓ sinks-inventory.json: P sinks in Q categories
  ✓ Blind spot gap: R sinks have no flow (→ Phase 4)
  ✓ Knowledge modules to load: [list from dispatch table]

[GATE: Phase 4 → Phase 5] — VERIFY (re-read code, not from memory)
  ✓ Re-read source/sink of each finding. HTTP-reachable? Auth bypass confirmed? Trace correct?
  ✓ No commented-out code in exploit path. Classpath gadgets present in pom.xml.
  ✓ Uncertain → sheep.md. Rule: can't verify → downgrade to suspicious.
```

## Post-Audit Closure (Phase 5)

After reports, create `result/<project>/audit-summary.md`:

1. **Project info** — name, URL, tech stack, audit date
2. **Coverage checklist** — every type checked: SQL injection | Deserialization | File upload | Command injection | Expression injection | JNDI | JDBC URL | Auth bypass | SSRF
3. **Findings table** — ID, title, severity, CVSS
4. **Method notes** — deviations from standard pipeline and why

**sheep.md**: Uncertain findings → human review, max 3. Each: file+line, code, why uncertain, suggested exploration.

Reflect after audit: any pattern to improve the skill?

## Proactive Triggers

| Condition | Action |
|-----------|--------|
| 0 data flows from CPG | Skip to Phase 4 blind spot audit directly |
| Fastjson 1.x detected | Prioritize deserialization knowledge first |
| Custom AuthFilter/Interceptor | **Always run Phase 4A auth audit** — load auth-bypass.md, read every doFilter/preHandle |
| MyBatis `${}` in XML | Flag SQL injection regardless of CPG flow |
| Shiro < 1.10.0 | Check CVE table in knowledge/auth-bypass.md |
| ScriptEngine.eval() hit | Check if expression is DB-stored template or user input |

## Reference Index

| Need | Look here |
|------|-----------|
| Phase steps | [references/pipeline-phases.md](references/pipeline-phases.md) |
| Docker env setup | [references/docker-setup.md](references/docker-setup.md) |
| Project discovery | [references/project-discovery.md](references/project-discovery.md) |
| Triage scoring | [references/triage-matrix.md](references/triage-matrix.md) |
| CNVD report template | [references/cnvd-report-template.md](references/cnvd-report-template.md) |
| Severity rating | [references/SEVERITY_RATING.md](references/SEVERITY_RATING.md) |
| DSL syntax, source/sink catalog | [references/cpg-query-reference.md](references/cpg-query-reference.md) |
| EQ-1~4 enhanced queries | [references/code-insight-queries.md](references/code-insight-queries.md) |
| `.sc` query templates | [queries/](queries/) |
| Component CVE YAML (~90 CVEs) | [references/component-cve-rules.yaml](references/component-cve-rules.yaml) |
| WAF bypass patterns | [references/waf-bypass-checklist.md](references/waf-bypass-checklist.md) |
| Deep ref: JDBC attack | [references/jdbc-attack-guide.md](references/jdbc-attack-guide.md) |
| Deep ref: Auth bypass | [references/auth-bypass-guide.md](references/auth-bypass-guide.md) |

### Knowledge Modules (Phase 3 dispatch)
`knowledge/` — SQL injection, deserialization, JDBC attack, expression injection, command injection, JNDI injection, file operations, auth bypass, component CVE, ghost byte.

## Communication

- Bottom line first: verdict before explanation. Confidence: 🟢 verified / 🟡 likely / 🔴 assumed
- "I don't know" > fake confidence. Data flow results determine knowledge loading — don't pre-load.
