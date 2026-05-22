# WAF Bypass Audit Checklist

When auditing a validator/filter/sanitizer during Phase 4 blind spot analysis, actively hunt for these bypass patterns. Do NOT accept "has validation" = "safe".

---

## 1. Path Traversal Bypass

| Pattern | Code Signal | Bypass Test |
|---------|------------|-------------|
| Simple `replace("..", "")` | `.replace("..", "")` not `.replaceAll` | `..../` -> `../` after replace |
| No normalization | Missing `Path.normalize()` or `getCanonicalPath()` | Unicode `..` or `..%252f` |
| Regex without anchors | `matches(".*[a-z].*")` instead of `matches("^[a-z]+$")` | Newline injection `foo\n../etc` |
| Case-sensitive check | `.contains("..")` on original path | On Windows: `..\\` |
| Encoding bypass | Check before URL decoding | `%2e%2e%2f` -> `../` after decode |

## 2. Extension Whitelist Bypass

| Pattern | Code Signal | Bypass Test |
|---------|------------|-------------|
| `lastIndexOf(".")` | `fileName.substring(fileName.lastIndexOf("."))` | `file.jsp%00.jpg` (null byte), `file.jsp;.jpg` (semicolon) |
| EndsWith check | `fileName.endsWith(".jpg")` | `file.jsp.jpg` (double extension) |
| Trim then check | `fileName.trim().endsWith(...)` | Spaces/unicode whitespace at boundaries |
| Regex `\.\w+$` | `matches(".*\\.\\w{3,4}$")` | `file.jsp.jpg` -- which extension does the OS see? |

## 3. Regex Validation Bypass

| Pattern | Code Signal | Bypass Test |
|---------|------------|-------------|
| Missing `^...$` anchors | `Pattern.compile("\\w+")` | `foo\n<script>alert(1)</script>` passes |
| DOTALL flag | `Pattern.compile("...", Pattern.DOTALL)` | `.` matches `\n`, bypasses line-based filters |
| Backtracking ReDoS | `^(a+)+$` with crafted input | DoS vector |
| Unicode properties | `\\w` matches `_` and Unicode letters | Non-ASCII characters pass unexpectedly |
| Case-insensitive | `(?i)` without unicode awareness | Unicode case folding attacks |

## 4. SQL Injection Bypass (ORM Context)

| Pattern | Code Signal | Bypass Test |
|---------|------------|-------------|
| ORDER BY injection | `.orderByAsc(Entity::getField)` where field name from string | Can't parameterize -- check if field name is whitelisted |
| GROUP BY injection | `.groupBy(Entity::getField)` | Same as ORDER BY |
| Like clause | `.like(Entity::getField, "%" + userInput + "%")` | `%`, `_`, `\` need escaping |
| Dynamic table name | Table name from config -> attacker can poison config | Check config injection vectors |
| MyBatis `${}` | `${columnName}` in XML mapper or `@Select` | Direct string interpolation, NOT parameterized |
| MyBatis `#{}` | `#{value}` in XML or annotation | SAFE -- parameterized |

## 5. Auth Bypass Patterns

| Pattern | Code Signal | Bypass Test |
|---------|------------|-------------|
| Header spoofing | `request.getHeader("X-Forwarded-For")` without validation | Spoof IP bypass IP-based rate limiting/auth |
| Token from header | `request.getHeader("token")` with no signature validation | Forge token if generation is predictable |
| Token from cookie | `@CookieValue("token")` without HttpOnly/Secure | Token stolen via XSS or MITM |
| OPTIONS bypass | No method check in filter | `OPTIONS /admin/api` passes through |
| Excluded path pattern | `/admin/**` excluded but `/admin` (no trailing /) not | Path normalization differences |

## 6. File Upload Bypass

| Pattern | Code Signal | Bypass Test |
|---------|------------|-------------|
| Content-type only | Check `file.getContentType()` not extension | Spoof Content-Type header |
| Magic bytes not checked | No `MagicNumber` or file header verification | Upload JSP as `image/jpeg` with JSP payload after JPEG header |
| SVG allowed | SVG in whitelist | SVG can contain `<script>` -- XSS via SVG |
| MIME from extension | Check extension THEN set Content-Type from extension | Double-extension: `file.jsp.jpg` |
| Zip/tar upload | Archive formats in whitelist | Zip slip: `../../../etc/cron.d/backdoor` in zip entry names |

## 7. Validator Code Questions

When reading validator code, ask these 7 questions:

1. **Does it NORMALIZE before validating?** (Unicode NFKC, URL decode, case fold)
2. **Does it use allowlist or blocklist?** (allowlist > blocklist)
3. **Is the regex anchored?** (`^...$` with no `\n` bypass)
4. **Can the check be bypassed by encoding?** (double URL encode, unicode, hex entity)
5. **Is it the same check applied consistently?** (different checks for different code paths)
6. **Does the check happen before OR after the dangerous operation?** (TOCTOU)
7. **Can I control BOTH the filename AND the path?** (path construction chain analysis)
