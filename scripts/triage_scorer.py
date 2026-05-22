#!/usr/bin/env python3
"""Score a Java project for vulnerability mining suitability (0-100 scale).

Usage:
  python triage_scorer.py ./repo/project-name
  python triage_scorer.py ./repo/project-name --json

Scoring model:
  RED signals (any = ABORT, score forced to 0):
    - Spring Security / Sa-Token / Shiro / @PreAuthorize
  GREEN signals (additive, max ~100):
    - String-concat SQL or Statement.execute* : +20
    - ScriptEngine.eval() / SpEL parseExpression(): +15
    - Custom AuthFilter (DIY auth): +15
    - Runtime.exec/ProcessBuilder with variable args: +15
    - Fastjson 1.x parseObject: +15
    - Raw JDBC Statement (not MyBatis): +20
    - > 30 Controllers: +5
  Penalties:
    - > 10 Maven modules: -10
  Decision bands:
    >= 60: DEEP_DIVE
    40-59: STANDARD
    15-39: FAST_TRACK
    < 15: ABORT
"""

import json
import os
import re
import subprocess
import sys


RED_PATTERNS = [
    (r'@EnableWebSecurity|WebSecurityConfigurerAdapter|SecurityFilterChain',
     'Spring Security (global - no Shiro detected)'),
    (r'SaToken|StpUtil|@SaCheckPermission', 'Sa-Token'),
    (r'@PreAuthorize|@PostAuthorize', '@PreAuthorize method security'),
]
# Shiro is YELLOW (penalty, not ABORT) — many Shiro projects have anon endpoints
# Spring Security is also YELLOW if Shiro is co-present (both in different modules)
YELLOW_PATTERNS = [
    (r'import org\.apache\.shiro', -10, 'Apache Shiro (verify ShiroFilter scope)'),
]

GREEN_PATTERNS = [
    (r'".*SELECT.*\+|\.execute\(\s*.*\+', 20, 'String-concat SQL'),
    (r'\.createStatement\(|Statement\.execute\(|DriverManager', 20, 'Raw JDBC Statement'),
    (r'Runtime\.getRuntime\(\)|ProcessBuilder', 15, 'Runtime.exec/ProcessBuilder'),
    (r'ScriptEngine|\.eval\(', 15, 'ScriptEngine.eval'),
    (r'\.parseObject|readObject|readValue', 15, 'Deserialization entry'),
    (r'implements\s+Filter|extends\s+OncePerRequestFilter', 15, 'Custom AuthFilter'),
]


def grep_any(patterns: list, root: str) -> set:
    """Run grep patterns with extended regex (-E) and return set of matching pattern indices."""
    matches = set()
    for i, (pattern, _) in enumerate(patterns):
        try:
            result = subprocess.run(
                ['grep', '-rEn', '--include=*.java', '-l', pattern, root],
                capture_output=True, text=True, timeout=30
            )
            if result.stdout.strip():
                matches.add(i)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
    return matches


def count_controllers(root: str) -> int:
    """Count files with @RestController / @Controller / @RequestMapping."""
    try:
        result = subprocess.run(
            ['grep', '-rEn', '--include=*.java', '-l',
             r'@RestController|@Controller|@RequestMapping',
             root],
            capture_output=True, text=True, timeout=30
        )
        return len(result.stdout.strip().split('\n')) if result.stdout.strip() else 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return 0


def count_modules(root: str) -> int:
    """Count Maven modules from pom.xml."""
    pom = os.path.join(root, 'pom.xml')
    if not os.path.exists(pom):
        return 1
    try:
        with open(pom, 'r') as f:
            return len(re.findall(r'<module>', f.read()))
    except Exception:
        return 1


def _run_yellow_scan(root: str) -> list:
    """Run YELLOW scan and return list of (name, penalty) tuples."""
    yellow_flags = []
    for pattern, penalty, name in YELLOW_PATTERNS:
        try:
            result = subprocess.run(
                ['grep', '-rEn', '--include=*.java', '-l', pattern, root],
                capture_output=True, text=True, timeout=30
            )
            if result.stdout.strip():
                yellow_flags.append((name, penalty))
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
    return yellow_flags


def _run_red_scan(root: str, has_shiro: bool) -> tuple:
    """Run RED scan. Returns (red_hits, downgraded_yellow_flags)."""
    red_hits = []
    downgraded = []
    for pattern, name in RED_PATTERNS:
        try:
            result = subprocess.run(
                ['grep', '-rEn', '--include=*.java', '-l', pattern, root],
                capture_output=True, text=True, timeout=30
            )
            if result.stdout.strip():
                if 'Spring' in name and has_shiro:
                    downgraded.append((name + ' (downgraded: Shiro co-present)', -5))
                else:
                    red_hits.append(name)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
    return red_hits, downgraded


def _run_green_scan(root: str) -> tuple:
    """Run GREEN scan. Returns (score, green_flags)."""
    green_flags = []
    score = 0
    for pattern, points, name in GREEN_PATTERNS:
        try:
            result = subprocess.run(
                ['grep', '-rEn', '--include=*.java', '-l', pattern, root],
                capture_output=True, text=True, timeout=30
            )
            if result.stdout.strip():
                score += points
                green_flags.append(name)
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
    return score, green_flags


def score_project(root: str) -> dict:
    """Score a project and return structured result."""
    # Step 1: YELLOW scan FIRST (to know if Shiro is present)
    yellow_flags = _run_yellow_scan(root)
    has_shiro = any('Shiro' in name for name, _ in yellow_flags)

    # Step 2: RED scan (downgrades Spring Security if Shiro present)
    red_hits, downgraded = _run_red_scan(root, has_shiro)
    yellow_flags.extend(downgraded)

    # If any RED flags remain, ABORT
    if red_hits:
        return {
            'score': 0,
            'verdict': 'ABORT',
            'reason': f"Red flags found: {', '.join(red_hits)}",
            'red_flags': red_hits,
            'green_flags': [],
            'yellow_flags': [name for name, _ in yellow_flags],
            'controllers': 0,
            'modules': 0,
        }

    # Step 3: GREEN scan
    score, green_flags = _run_green_scan(root)

    # Bonus: controllers
    controllers = count_controllers(root)
    if controllers > 30:
        score += 5
        green_flags.append(f'{controllers} Controllers (+5)')

    # Penalty: modules
    modules = count_modules(root)
    if modules > 10:
        score -= 10

    # Apply YELLOW penalties
    for name, penalty in yellow_flags:
        score += penalty

    score = max(0, min(100, score))

    if score >= 60:
        verdict = 'DEEP_DIVE'
    elif score >= 40:
        verdict = 'STANDARD'
    elif score >= 15:
        verdict = 'FAST_TRACK'
    else:
        verdict = 'ABORT'

    return {
        'score': score,
        'verdict': verdict,
        'reason': f"Score {score}: {len(green_flags)} green signals, {modules} modules",
        'red_flags': [],
        'yellow_flags': [name for name, _ in yellow_flags],
        'green_flags': green_flags,
        'controllers': controllers,
        'modules': modules,
    }


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ('--help', '-h'):
        print("Usage: triage_scorer.py <project-root> [--json]", file=sys.stderr)
        print("  project-root: directory containing pom.xml and src/", file=sys.stderr)
        sys.exit(1)

    root = sys.argv[1]
    use_json = '--json' in sys.argv

    if not os.path.isdir(root):
        print(f"ERROR: {root} is not a directory", file=sys.stderr)
        sys.exit(1)

    result = score_project(root)

    if use_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Score: {result['score']}/100 → {result['verdict']}")
        if result['red_flags']:
            print(f"RED flags: {', '.join(result['red_flags'])}")
        if result.get('yellow_flags'):
            print(f"YELLOW flags: {', '.join(result['yellow_flags'])}")
        if result['green_flags']:
            print(f"Green flags: {', '.join(result['green_flags'])}")
        print(f"Controllers: {result['controllers']} | Modules: {result['modules']}")
        print(f"Verdict: {result['verdict']}")


if __name__ == "__main__":
    main()
