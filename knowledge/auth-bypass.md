# Auth Bypass — Audit Flow + Pattern Catalog

## Phase 4A: Auth Audit (Mandatory, ~15 min)

Auth audit is fundamentally different from dataflow analysis — it's about **interceptor execution flow** and **URI normalization gaps** between the auth layer and the servlet container. Must run BEFORE sink tracing (Phase 4B).

### Step 1: Identify the Framework (2 min)

```bash
# What auth mechanism exists?
grep -rn "implements Filter\|implements HandlerInterceptor\|extends OncePerRequestFilter\|HandlerInterceptorAdapter" src/
grep -rn "ShiroFilter\|shiroFilter\|filterChain" src/main/webapp/WEB-INF/
grep -rn "@PreAuthorize\|@RequiresPermissions\|@SaCheckPermission" src/
grep -rn "WebSecurityConfigurerAdapter\|SecurityFilterChain" src/
```

Determine which architecture:

| Framework | Auth entry | Key file to read |
|-----------|-----------|-----------------|
| Spring MVC Interceptor | `preHandle()` in `implements HandlerInterceptor` | spring-mvc.xml `<mvc:interceptors>` |
| Servlet Filter | `doFilter()` in `implements Filter` | web.xml `<filter-mapping>` |
| Shiro | `ShiroFilterFactoryBean` | applicationContext.xml filterChainDefinitions |
| Spring Security | `SecurityFilterChain` / `WebSecurityConfigurerAdapter` | Security config class |
| Annotation-only | No global filter, `@LoginUser` / `@RequiresPermissions` on methods | Each controller separately |

### Step 2: Map the Servlet Mapping (2 min)

```bash
grep -A2 "servlet-mapping\|url-pattern" src/main/webapp/WEB-INF/web.xml
```

Critical question: **which URL patterns go through the auth interceptor?**

```
DispatcherServlet maps: *.do, *.action     → interceptor applies
DispatcherServlet maps: /rest/*            → interceptor applies (same config)
Tomcat JspServlet maps: *.jsp              → interceptor DOES NOT apply
Static content: *.html, *.js, *.css        → interceptor DOES NOT apply
```

If JSP/static files bypass the interceptor, ANY file write to webroot → unauthenticated JSP execution.

### Step 3: Trace Execution Flow (5 min — most important)

Read every `preHandle()` / `doFilter()` **top-to-bottom as a chain of execution**. Draw the control flow:

```
preHandle() {
    [A] path check: contains("..")? → reject
    [B] regex match? → return true    ← is this BEFORE session check?
    [C] excludeUrls? → return true
    [D] moHuContain? → return true
    [E] session validation            ← which paths reach here?
    [F] menu/role check
}
```

**The key question**: does any `return true` at [B]/[C]/[D] fire BEFORE [E] session validation? If yes, those paths are unauthenticated.

Check each branch:
- What path pattern triggers early return?
- What endpoints map to that pattern? (match `@RequestMapping` annotations against the regex)
- Is the early return intentional or a misplaced shortcut?

### Step 4: URI Normalization Gap Matrix (3 min)

The interceptor sees one path, the container routes another. Build the gap matrix:

| Bypass variant | Payload example | Interceptor sees | Container routes to | Caught by `contains("..")`? |
|---------------|----------------|-----------------|-------------------|---------------------------|
| Basic `../` | `/rest/../admin/delete.do` | depends on decode | `/admin/delete.do` | YES |
| Semicolon `..;/` | `/rest/..;/admin/delete.do` | `..;` ≠ `..` in substring? | Tomcat: `/rest/../admin/delete.do` → `/admin/delete.do` | depends — `..;` contains `..` |
| `..;1=1/` | `/rest/..;1=1/admin/delete.do` | `..;1=1` ≠ `..` | Tomcat strips `;1=1` → `/rest/../admin/delete.do` | depends |
| Double encode `%252e` | `/rest/%252e%252e/admin/delete.do` | `%252e` ≠ `%2e` | double-decode → `../admin/delete.do` | NO |
| Unicode `.` | depends on container | `.` ≠ `.` | some containers decode unicode | NO |
| URL encode + semicolon | `/rest/%2e%2e;/admin.do` | contains `%2e` → caught | Tomcat strips `;` → `%2e%2e` → `..` | YES |
| Null byte `..%00` | `/rest/..%00/admin/delete.do` | `..%00` ≠ `..` | old containers truncate at `\0` | NO |

Test each variant against the actual interceptor checks. If `contains("..")` + `contains("%2e")` — semicolon with `..;` would contain `..` and be caught. But `%252e` would NOT be caught by either check.

### Step 5: Enumerate Endpoints → Auth Coverage (3 min)

```bash
# All URL mappings
grep -rn "@RequestMapping\|@GetMapping\|@PostMapping\|@PutMapping\|@DeleteMapping" src/

# Cross-reference with interceptor rules:
# For each endpoint path, does it match a bypass pattern from Step 3?
```

Checklist per endpoint:
- [ ] What's the full URL path? (servlet mapping + controller mapping)
- [ ] Does it go through the auth interceptor/filter?
- [ ] If yes, does any early-return branch catch it?
- [ ] If annotated auth: is the annotation present?
- [ ] What operations does the endpoint perform? (CRUD, file upload, RCE?)

---

## Pattern Catalog

### Root Cause

Java Web auth bypass almost always stems from **URI parsing mismatch** between the auth layer and the routing layer:

| Layer | What it uses | Example path |
|-------|-------------|--------------|
| Auth (Filter/Interceptor) | `getRequestURI()` | `/admin;.js` |
| Routing (Spring MVC) | `getServletPath()` | `/admin` |

**Verdict**: If `getRequestURI()` returns something the filter thinks is "public" but Spring MVC routes to a protected handler — bypass.

### 8 Bypass Patterns

### 1. Semicolon Suffix (most common)
```java
if (uri.endsWith(".js") || uri.endsWith(".css")) { chain.doFilter(req, resp); return; }
```
→ `GET /admin/userList;.js` — filter sees `.js` suffix → passes. Spring MVC truncates at `;` → routes to `/admin/userList`.

### 2. Path Traversal (`../`) — The Classic

**Principle**: Security filter checks the raw URL (still contains `../`), but the routing layer (Spring MVC, servlet container) normalizes it first. Mismatch → bypass.

**Sub-variants**:

| Variant | Payload | Filter sees | Router sees |
|---------|---------|-------------|-------------|
| Basic `../` | `/public/../admin/secret` | startsWith `/public/` ✓ | `/admin/secret` |
| URL encoded | `/public/%2e%2e/admin/secret` | contains `%2e` — caught? | `/admin/secret` |
| Double encoded | `/public/%252e%252e/admin` | `%252e` ≠ `%2e` → passes | double-decode → `../admin` |
| Semicolon (Tomcat) | `/public/..;/admin` | no `../` substring | `/admin` (Tomcat truncates at `;`) |
| Null byte | `/public/..%00/admin` | `..%00` ≠ `../` | some containers truncate at `\0` |
| Unicode | `/public/..//admin` | no slash char | normalized to `/` |
| Double slash | `/public//admin` | startsWith `/public/`? maybe | `//admin` = `/admin` |

**Common vulnerable filter patterns**:

```java
// Pattern A: startsWith check — bypass with ../
if (uri.startsWith("/public/")) { chain.doFilter(req, resp); return; }
// Bypass: GET /public/../admin/delete

// Pattern B: endsWith check — bypass with ; suffix
if (uri.endsWith(".js") || uri.endsWith(".css")) { chain.doFilter(req, resp); return; }
// Bypass: GET /admin/delete;.js

// Pattern C: contains check — bypass with encoding
if (uri.contains("/api/public/")) { chain.doFilter(req, resp); return; }
// Bypass: GET /api/public/..%2fadmin/secrets

// Pattern D: regex match — bypass with newline or unexpected chars
if (uri.matches("^/public/[a-zA-Z0-9/]+$")) { chain.doFilter(req, resp); return; }
// Bypass: GET /public/../admin/secrets (.. not in [a-zA-Z0-9/])
```

**Defense bypass**: Even when filter checks for `..`:

```java
// AuthInterceptor checks for .. — but can be bypassed
if (requestPath.contains("..") || requestPath.contains("%2e")) {
    response.sendError(400); return false;
}
// Bypass: GET /public/..;/admin  (Tomcat normalizes ..; → .. then truncates at ;)
// Bypass: GET /public/%252e%252e/admin  (double encoding, if not decoded before check)
```

### 2b. JSP / Static File Bypass (Spring MVC specific)

**Principle**: Spring MVC `DispatcherServlet` only handles `*.do` / `*.action` / `/rest/*`. AuthInterceptor as a Spring MVC interceptor only applies to these URLs. JSP files (`.jsp`), static files (`.html`, `.js`), and other extensions are served directly by the servlet container **without any Spring MVC interceptor processing**.

**Detection**: Check `web.xml` servlet-mapping:
```xml
<servlet-mapping>
    <servlet-name>springMvc</servlet-name>
    <url-pattern>*.do</url-pattern>  <!-- ONLY these go through AuthInterceptor -->
</servlet-mapping>
```

**Impact**: Any file written to webroot with `.jsp` extension is executable AND accessible without authentication. This turns any file-upload-to-webroot vuln into an unauthenticated RCE.

### 3. Double Encoding
```
GET /%2561dmin  → filter sees `%2561dmin` (not `/admin`) → passes
→ container decodes once to `%61dmin` → Spring MVC decodes again to `/admin`
```

### 4. HTTP Method Switch
```java
if (isGet && isAdmin(path)) { checkAuth(); }
```
→ `HEAD /admin/delete`, `OPTIONS /admin/delete`, `PUT /admin/delete` — filter only checks GET/POST.

### 5. Double Slash / Case Variation
```
GET //api/admin   → filter checks `/api/` prefix? `//api` may not match.
GET /Admin        → filter is case-sensitive? Spring MVC is not.
```

### 6. Annotation-Only Auth (No Global Filter)
```java
@RequiresPermissions("admin:view")
@GetMapping("/admin/users")
public Result listUsers() { ... }

@GetMapping("/admin/secrets")  // ← forgot @RequiresPermissions = public
public Result secrets() { ... }
```

### 7. Shiro Known CVEs
| CVE | Max Version | Payload |
|-----|------------|---------|
| CVE-2020-1957 | < 1.5.2 | `/xxx/..;/admin` |
| CVE-2020-11989 | < 1.5.3 | `/admin/..%2f` |
| CVE-2020-13933 | < 1.6.0 | `/admin/;page` |
| CVE-2020-17523 | < 1.7.1 | 空白字符注入 |
| CVE-2021-41303 | < 1.8.0 | `/admin/%2e` |
| CVE-2022-32532 | < 1.9.1 | `/admin%0a` |

### 8. Premature Return Before Session Check (Interceptor Execution Flow)

**Principle**: Custom `HandlerInterceptor.preHandle()` has session/login validation at the bottom but a blanket `return true` on a wide regex/path match at the top. The regex match fires first → session check is never reached for those paths.

**This is NOT a URI parsing bypass — it's a code execution order bug in the interceptor itself.**

**Detection pattern** (read the interceptor top-to-bottom):

```java
// VULNERABLE PATTERN:
public boolean preHandle(...) {
    String path = getRequestPath(request);

    // Step 1: broad regex match → return true IMMEDIATELY
    if (path.matches("^rest/[a-zA-Z0-9_/]+$")) {
        return true;  // ← EXIT HERE, everything below is dead code for /rest/*
    }

    // Step 2: excludeUrls check (also exits early)
    if (excludeUrls.contains(path)) { return true; }

    // Step 3: session validation — NEVER REACHED for /rest/*
    Client client = ClientManager.getInstance()
        .getClient(ContextHolderUtils.getSession().getId());
    if (client == null || client.getUser() == null) {
        response.sendRedirect("/login");
        return false;
    }

    // Step 4: menu permission check
    if (!hasMenuAuth(path, user)) { ... return false; }
    return true;
}
```

**Why this happens**: Developers add a convenience bypass for REST APIs (to skip the menu-auth check at Step 4), but place it ABOVE the session check (Step 3) instead of between Step 3 and Step 4. The result: REST paths skip ALL authentication, not just the menu check.

**Real-world example** — JeeWMS AuthInterceptor.java:95-97:
```java
// Line 95-97: placed BEFORE line 105 session check
if (requestPath.matches("^rest/[a-zA-Z0-9_/]+$")) {
    return true;  // ALL /rest/* paths are unauthenticated
}
// Line 105: session check — DEAD CODE for /rest/*
Client client = ClientManager.getInstance().getClient(...);
```

**Key indicators to grep for**:
```bash
# Find interceptors, then READ each preHandle() top-to-bottom
grep -rn "implements HandlerInterceptor\|extends HandlerInterceptorAdapter" src/
grep -rn "preHandle" src/

# For each preHandle, check: does any "return true" appear BEFORE session validation?
# Does any path regex match cover controller endpoints meant to be protected?
```

**Correct fix structure**:
```java
public boolean preHandle(...) {
    String path = getRequestPath(request);

    // Step 1: ONLY truly public paths (login, captcha, static)
    if (excludeUrls.contains(path)) { return true; }

    // Step 2: session validation — ALWAYS RUNS for all other paths
    Client client = ...;
    if (client == null || client.getUser() == null) {
        response.sendRedirect("/login"); return false;
    }

    // Step 3: broad path match — NOW SAFE because user is authenticated
    if (path.matches("^rest/[a-zA-Z0-9_/]+$")) {
        return true;  // authenticated, but skip menu permission check
    }

    // Step 4: menu permission check for web routes
    ...
}
```

## Detection Commands

```bash
# Find auth filter/interceptor entry points
grep -rn "getRequestURI\|getRequestURL\|getServletPath" --include="*.java" src/
grep -rn "startsWith\|endsWith\|contains" --include="*.java" src/ | grep -i "uri\|path\|url"

# Find ../ traversal checks (or lack thereof)
grep -rn "\.\.\|%2e\|pathTraversal\|normalize\|getCanonicalPath" --include="*.java" src/

# Find Spring MVC servlet mapping (which extensions bypass interceptor?)
grep -rn "servlet-mapping\|url-pattern" src/main/webapp/WEB-INF/web.xml

# Find Shiro filter chain (which paths are excluded?)
grep -rn "ShiroFilter\|anon\|authc\|filterChain" --include="*.xml" --include="*.ini" src/
```

## Exploitability Assessment

Auth bypass severity depends on what it exposes:
- Bypass → RCE endpoint = Critical (C-AUTH-001)
- Bypass → data export/sensitive config = High (H-AUTH-001)
- Bypass → read-only info = Medium (M-AUTH-001)
- Bypass → low-sensitivity pages = Low, usually not CNVD-reportable

## Common False Positives

- Spring Security `WebSecurityConfigurerAdapter` with `permitAll()` — check if `/admin/**` is explicitly protected
- Filter that delegates to a custom annotation check — grep each `@RequestMapping` for the annotation
- Shiro with both global Filter AND annotation — verify all endpoints have one or the other
