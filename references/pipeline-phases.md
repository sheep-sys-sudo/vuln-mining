# Pipeline Phase Details

Load the relevant section when executing each phase. Not loaded at skill invocation — look up on demand.

---

## Pre-Phase: Setup & Triage

### Step 0: Select Target

Use [project-discovery.md](project-discovery.md) for project selection criteria, discovery method, and hard abort signals. Clone to `./repo/<name>` → output to `./result/<name>/joern/`.

### Step 1: Triage (5 min max)

Run `scripts/triage_scorer.py <project-path> --json` or the manual grep blocks in [triage-matrix.md](triage-matrix.md).

| RED Signal | Verdict |
|-----------|---------|
| Spring Security / Sa-Token / Shiro / @PreAuthorize | **ABORT** |
| > 10 Maven modules | -10 penalty |

See [triage-matrix.md](triage-matrix.md) for full scoring matrix and target priority types.

### Step 2: CPG Generation

**HARD RULES**: (1) NEVER kill javasrc2cpg/Maven. (2) NEVER remove `--fetch-dependencies`. (3) NEVER do manual code audit during CPG generation.

```bash
javasrc2cpg <project-path> \
  -J-Xmx8092m \
  --output result/<project>/joern/cpg.bin \
  --fetch-dependencies \
  --enable-file-content
```

### Step 3: CPG Quality Gate

Copy `templates/validate.sc.tmpl` → run via joern → extract JSON with `scripts/extract_json.py`.

| External % | Verdict | Action |
|-----------|---------|--------|
| > 60% | REJECT | Regenerate with `--fetch-dependencies` |
| 40-60% | MARGINAL | Proceed, expect 50-70% fewer flows |
| < 40% | PASS | Proceed normally |

---

## Phase 1: Source Discovery

1. Copy `templates/sources.sc.tmpl`, adapt source patterns to detected framework
2. Run: `joern --script sources.sc <cpg.bin> | python scripts/extract_json.py --stdin > sources.json`
3. Report: total sources, breakdown by category, top source-heavy files

---

## Phase 2: Data Flow Extraction

1. Copy `templates/dataflow.sc.tmpl` and `templates/sinks.sc.tmpl`, adapt sink patterns
2. Run both scripts → `baseline.json` + `sinks-inventory.json`
3. For DEEP_DIVE: run EQ-1~4 enhanced queries (see [code-insight-queries.md](code-insight-queries.md))
4. Compute blind spot gap: which sink categories have 0 flows?

**MANDATORY**: if `sinks-inventory.json` is empty, auto-run EQ-2 (Deep Sink Discovery) in [code-insight-queries.md](code-insight-queries.md).

---

## Phase 3: AI Vulnerability Analysis

### Step 1: Auto-Pre-Filter (4 Mechanical Filters)

1. **SSRF hardcoded host**: URL host is constant → auto-FP
2. **Command hardcoded**: ProcessBuilder/Runtime.exec string is hardcoded → auto-FP
3. **SQL PreparedStatement**: Variable came from `conn.prepareStatement(constant)` → auto-FP
4. **Source tier**: Process L1 first, L2 second, skip L3 on time-constrained runs

### Step 2: Analyze
For each surviving flow: read sink source code, trace data path, check sanitizers, determine auth requirement.

### Step 3: Classify

```json
{"verdict": "confirmed|suspicious|false_positive", "vulnerability_type": "...", "cwe": "CWE-...",
 "severity": "critical|high|medium|low", "source": {...}, "sink": {...}, "explanation": "...",
 "exploitation_scenario": "...", "patch_suggestion": "..."}
```

---

## Phase 4: Blind Spot Sink Audit

**CRITICAL**: Exhaust CPG queries before opening source files. CPG traces 20+ files in seconds.

### Step 1: Auto-Triage
Copy `templates/sink-triage.sc.tmpl` → run to classify by HTTP reachability.
- `reachable = "http"` → HIGH priority
- `reachable = "cli"` → LOW, quick scan
- `reachable = "internal"` → LOW, skip

### Step 2: CPG-First Analysis
For each HTTP-reachable sink:
1. Caller analysis — who calls the enclosing method? Trace up to Controller
2. Argument source — DB column? HTTP param? Config file?
3. Sanitizer detection — any validation/encoding on the path?
4. Apply [waf-bypass-checklist.md](waf-bypass-checklist.md)

Only THEN read source files for context CPG can't provide.

### Step 3: Output
- Confirmed → `findings.json` (with `"via": "blind-spot-audit"`)
- Uncertain RCE → `sheep.md` (max 3 items, each with WHY uncertain + verification checklist)

---

## Phase 5: CNVD Reports

Write per-vuln reports per the 8-section template in [cnvd-report-template.md](cnvd-report-template.md). Finalize: append project to `readed.txt`, ask user keep/delete CPG.
