# Project Triage Matrix

Quick 5-minute grep scan before investing 30+ minutes in CPG generation.

## Triage Decision Bands

| Score | Verdict | Max Time | Pipeline Scope |
|-------|---------|----------|----------------|
| >= 60 | **DEEP_DIVE** | Full (2-4h) | All phases, all EQ-1~4, all sinks |
| 40-59 | **STANDARD** | 1-2h | Full pipeline, EQ-1 + EQ-2 only |
| 15-39 | **FAST_TRACK** | 45 min | CPG + Phase 1-2 + quick auth audit |
| < 15 | **ABORT** | 5 min | Move to next candidate |

Any RED signal = immediate ABORT, regardless of score.

## RED Signals (Hard Abort)

| Signal | What to grep | Reason |
|--------|-------------|--------|
| Spring Security | `SpringSecurity\|@EnableWebSecurity\|SecurityConfig` | No bypasses in Spring Security |
| Sa-Token | `SaToken\|StpUtil\|@SaCheckPermission` | RBAC is enforced |
| Apache Shiro | `import org.apache.shiro` | Weakened but still need verified bypass |
| @PreAuthorize | `@PreAuthorize\|@PostAuthorize` | Method-level RBAC, near impossible to bypass |

## GREEN Signals (Additive Scoring)

| Signal | Points | What to grep |
|--------|--------|-------------|
| String-concat SQL | +20 | `".*SELECT.*\+"` |
| Raw JDBC Statement | +20 | `\.createStatement(\|Statement\.execute(\|DriverManager` |
| ScriptEngine.eval | +15 | `ScriptEngine\|\.eval(` |
| Custom AuthFilter | +15 | `implements Filter\|extends OncePerRequestFilter` |
| Deserialization entry | +15 | `\.parseObject\|readObject\|readValue` |
| Runtime.exec | +15 | `Runtime.getRuntime()\|ProcessBuilder` |
| > 30 Controllers | +5 | Count `@(Rest)?Controller\|@RequestMapping` files |

## Penalties

| Condition | Penalty |
|-----------|---------|
| > 10 Maven modules | -10 |

## Target Priority Types

1. **OA协同办公** -- DIY auth, raw SQL, file upload
2. **ERP进销存** -- Dynamic SQL, report engines
3. **CMS内容管理** -- Template injection, file upload
4. **低代码平台** -- Expression engines, dynamic SQL
5. **BBS论坛** -- File upload, SSRF
6. **问卷/博客系统** -- Lighter attack surface, lower priority

## Pre-Phase Quick Check

```bash
PROJ=./repo/<project-name>

# BLOCK A: Framework & Entry Points
grep -r "import org.springframework" --include="*.java" -l "$PROJ" | head -5
grep -r "@RestController\|@Controller\|@RequestMapping\|@GetMapping\|@PostMapping" --include="*.java" -l "$PROJ" | wc -l

# BLOCK B: RED FLAGS
grep -rn "SpringSecurity\|@EnableWebSecurity\|SecurityConfig" --include="*.java" "$PROJ" | head -5
grep -rn "SaToken\|StpUtil\|@SaCheckPermission" --include="*.java" "$PROJ" | head -5
grep -rn "import org.apache.shiro" --include="*.java" "$PROJ" | head -5
grep -rn "@PreAuthorize\|@PostAuthorize" --include="*.java" "$PROJ" | head -5

# BLOCK C: GREEN FLAGS
grep -rn '".*SELECT.*\+' --include="*.java" "$PROJ" | head -10
grep -rn '\.execute\(\s*.*\+' --include="*.java" "$PROJ" | head -10
grep -rn "Runtime.getRuntime\|ProcessBuilder" --include="*.java" "$PROJ" | head -10
grep -rn "ScriptEngine\|\.eval(" --include="*.java" "$PROJ" | head -15
grep -rn "implements Filter\|extends OncePerRequestFilter" --include="*.java" "$PROJ" | head -10
grep -rn "\.parseObject\|readObject\|readValue" --include="*.java" "$PROJ" | head -10
grep -rn "\.createStatement\|Statement\.execute\|DriverManager" --include="*.java" "$PROJ" | head -10

# BLOCK D: Build System
ls "$PROJ"/pom.xml "$PROJ"/build.gradle 2>/dev/null
grep -c "<module>" "$PROJ"/pom.xml 2>/dev/null
```

Or use the Python scorer: `python scripts/triage_scorer.py $PROJ --json`
