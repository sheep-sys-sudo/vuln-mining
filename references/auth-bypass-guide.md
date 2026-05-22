# Auth Bypass Audit Guide

Java Web 鉴权绕过的最常见根因：**不同层对同一请求的路径解析不一致**。Filter/Interceptor 用 `getRequestURI()` 做鉴权判断，Spring MVC 用 `getServletPath()` 做路由分发。

---

## 核心原理：URI 解析差异

| 请求路径 | `getRequestURI()` | `getServletPath()` |
|----------|-------------------|--------------------|
| `/admin;.js` | `/admin;.js` | `/admin` |
| `/public/../admin` | `/public/../admin` | `/admin` |
| `//api/admin` | `//api/admin` | `/api/admin` |
| `/%61dmin` | `/%61dmin` | `/admin` |

**鉴权用 `getRequestURI()` → 绕过 → 路由用 `getServletPath()` → 正常访问**。

---

## 快速检测命令

```bash
# 1. 找到所有鉴权 Filter/Interceptor
grep -rn "getRequestURI\|getRequestURL" --include="*.java" src/

# 2. 检查路径匹配方式
grep -rn "startsWith\|endsWith\|contains\|equals\|matches" --include="*.java" src/ \
  | grep -i "uri\|path\|url"

# 3. 检查是否有路径规范化
grep -rn "normalize\|replaceAll.*;\|URLDecoder.decode\|getServletPath\|UrlPathHelper" \
  --include="*.java" src/

# 4. Shiro 版本检查（已知 CVE 检查）
grep -rn "shiro" pom.xml
grep -rn "shiro-core\|shiro-spring" pom.xml
```

---

## 7 类绕过模式

### 1. 分号后缀绕过（最常见）

```java
// ❌ 漏洞模式
String uri = request.getRequestURI();
if (uri.endsWith(".js") || uri.endsWith(".css")) {
    chain.doFilter(req, resp); return;  // 放行！
}
```
```http
GET /admin/userList;.js HTTP/1.1
```

**检测**：`uri.endsWith()` + 静态资源后缀白名单 + `getRequestURI()`

### 2. 路径穿越绕过

```java
// ❌ 漏洞模式
String uri = request.getRequestURI();
if (uri.startsWith("/public/")) { chain.doFilter(req, resp); return; }
```
```http
GET /public/../admin/secret HTTP/1.1
```

**检测**：`uri.startsWith()` + 公开路径前缀 + 无 `normalize()`

### 3. 编码绕过

```http
GET /%61dmin HTTP/1.1           # URL 编码
GET /%2561dmin HTTP/1.1         # 双重编码
```
```java
// ❌ uri.contains("/admin") → 不匹配 %61dmin → 放行 → 路由解码后命中 /admin
```

### 4. HTTP 方法绕过

```http
GET  /admin/delete HTTP/1.1    → 403（GET 被拦截）
HEAD /admin/delete HTTP/1.1    → 200（HEAD 未被拦截）
PUT  /admin/delete HTTP/1.1    → 200（PUT 未被拦截）
OPTIONS /admin/delete HTTP/1.1 → 200
```

```java
// ❌ 鉴权只拦截了 GET/POST
if (request.getMethod().equals("GET") || request.getMethod().equals("POST")) {
    checkAuth();
}
```

### 5. 白名单逻辑缺陷

```java
// ❌ 只检查路径包含 "/api/" 即放行
if (uri.contains("/api/")) { chain.doFilter(req, resp); return; }
// 但 /api/ 下的管理接口也需要鉴权
```

### 6. 尾部斜杠绕过（Spring Security < antMatchers）

```http
GET /admin/ HTTP/1.1   → 绕过 antMatchers("/admin")，但不绕过 mvcMatchers
```

### 7. 注解权限 + 无全局 Filter

```java
// ❌ 只有 @RequiresPermissions 注解，没有全局 Filter
// 忘记加注解的方法 = 公开端点
@RequiresPermissions("admin:view")
@GetMapping("/admin/users")
public Result listUsers() { ... }

@GetMapping("/admin/secrets")  // ← 忘记加注解 = 公开！
public Result secrets() { ... }
```

---

## Shiro 已知 CVE 快速判断

| CVE | 版本范围 | Payload | 前提 |
|-----|---------|---------|------|
| CVE-2020-1957 | < 1.5.2 | `/xxx/..;/admin` | Spring 动态控制器 |
| CVE-2020-11989 | < 1.5.3 | `/admin/..%2f` | Spring 动态控制器 |
| CVE-2020-13933 | < 1.6.0 | `/admin/;page` | 需 `/*` 通配符 |
| CVE-2020-17523 | < 1.7.1 | 空白字符注入 | Shiro + Spring 集成 |
| CVE-2021-41303 | < 1.8.0 | `/admin/%2e` | 路径匹配 |
| CVE-2022-32532 | < 1.9.1 | `/admin%0a` | RegexRequestMatcher |

---

## CPG 集成查询

```scala
// 查找所有使用 getRequestURI 的 Filter/Interceptor
cpg.method.where(_.name(".*doFilter.*|.*preHandle.*"))
  .where(_.code(".*getRequestURI.*|.*getRequestURL.*")).l

// 查找所有包含 endsWith/startsWith 的鉴权方法
cpg.method.where(_.code(".*endsWith.*|.*startsWith.*"))
  .where(_.code(".*uri.*|.*url.*|.*path.*"))
  .whereNot(_.isExternal(true)).l

// 查找缺少安全注解的 @RequestMapping 方法
cpg.method.where(_.annotation.name(".*Mapping.*"))
  .whereNot(_.annotation.name(".*(PreAuthorize|Secured|RolesAllowed|RequiresPermissions).*"))
  .map(m => (m.fullName, m.file.name.l.headOption, m.lineNumber)).l
```

---

## 审计优先级

1. 🔴 先用 grep 找 `getRequestURI()` + 静态资源白名单 → 分号绕过
2. 🔴 Shiro < 1.10.0 → CVE 逐个验证
3. 🟠 `startsWith("/public")` + 无 `normalize()` → 路径穿越
4. 🟡 `@RequiresPermissions` 无全局 Filter → 扫描遗漏注解的方法
5. 🟡 Spring Security `antMatchers` → 尾部斜杠绕过
