# JDBC Connection String Injection

JDBC 连接串注入 ≠ SQL 注入。攻击者控制 JDBC URL 时，可通过各数据库驱动的特殊参数实现 RCE、反序列化、任意文件读取，无需任何 SQL 语句。

---

## 攻击向量总览

| 数据库 | 危险参数 | 攻击效果 | CVE 案例 |
|--------|---------|---------|---------|
| **MySQL** | `autoDeserialize=true` | 反序列化 RCE | CVE-2021-2471 |
| | `allowLoadLocalInfile=true` | 任意文件读取 | — |
| | `detectCustomCollations=true` | 反序列化 RCE | — |
| **PostgreSQL** | `socketFactory=class` | 任意类实例化 → RCE | CVE-2022-21724 |
| | `sslfactory=class` | 任意类实例化 → RCE | CVE-2022-26520 |
| | `loggerLevel=debug` + `loggerFile=path` | 任意文件写入 | CVE-2024-1597 |
| **DB2** | `clientRerouteServerListJNDIName=ldap://` | JNDI 注入 → RCE | CVE-2025-58045 |
| | `clientRerouteServerListJNDIName=rmi://` | JNDI 注入 → RCE | — |
| **H2** | `INIT=RUNSCRIPT FROM 'http://'` | 远程脚本执行 → RCE | CVE-2022-23221 |
| | `INIT=CREATE ALIAS ... AS 'code'` | 代码执行 | CVE-2021-42392 |
| **Oracle** | `PROTOCOL=tcps` + SSO | XXE | CVE-2021-2351 |
| **SQLite** | `load_extension` | 本地库加载 → RCE | CVE-2023-32697 |
| **IBM DB2** | `jndiName=ldap://` | JNDI 注入 | CVE-2024-31880 |
| **MariaDB** | `allowLocalInfile=true` | 任意文件读取 | CVE-2022-42009 |

---

## 常见漏洞场景

### 场景 1：数据源连接测试接口

```java
// ❌ 高危：前端传入 JDBC URL 直接测试连接
@PostMapping("/datasource/test")
public Result testConnection(@RequestBody DataSourceDto dto) {
    Connection conn = DriverManager.getConnection(dto.getJdbcUrl(), dto.getUsername(), dto.getPassword());
    return Result.ok("连接成功");
}
// 攻击：POST /datasource/test  body: {"jdbcUrl": "jdbc:mysql://attacker:3306/db?autoDeserialize=true", ...}
```

### 场景 2：动态数据源切换

```java
// ❌ 高危：租户/客户自行配置数据源
public void switchDataSource(String tenantJdbcUrl) {
    DruidDataSource ds = new DruidDataSource();
    ds.setUrl(tenantJdbcUrl);  // 用户可控
    ds.init();
}
```

### 场景 3：配置文件注入

```yaml
# ❌ 危险配置从外部可控
spring:
  datasource:
    url: ${JDBC_URL:jdbc:mysql://localhost/db}  # 环境变量可控
```

---

## 审计检查清单

### CPG 数据流检测

```scala
// Sink: DriverManager.getConnection
def sink = cpg.call.methodFullName("java.sql.DriverManager.getConnection:.*")
// Source: HTTP 参数/请求体
def source = cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getParameter:.*")
```

### Grep 快速扫描

```bash
# 查找所有 JDBC URL 拼接点
grep -rn "getConnection\|setUrl\|setJdbcUrl\|createDataSource" --include="*.java" src/

# 查找动态 JDBC 参数
grep -rn "allowLoadLocalInfile\|autoDeserialize\|socketFactory\|sslfactory\|INIT=\|clientRerouteServerListJNDIName\|allowUrlInLocalInfile" --include="*.java" src/

# 查找 H2 控制台暴露
grep -rn "webAllowOthers\|h2Console\|H2Console" --include="*.java" --include="*.properties" --include="*.xml"
```

### 手动审查要点

1. **`DriverManager.getConnection()` 的每个调用点** — URL 参数从哪来？
2. **Druid/HikariCP 等连接池的 `setUrl()` 调用** — 是否用户可控？
3. **H2 / Derby 等嵌入式数据库** — 是否暴露 console？
4. **黑名单 vs 白名单** — JDBC 协议的参数白名单远比黑名单安全
5. **Classpath 上的 gadget 链** — Fastjson/CommonsCollections/AspectJWeaver 等

---

## 安全 JDBC URL 处理

```java
// ✅ 正确：白名单 + 协议前缀固定
private static final Set<String> ALLOWED_HOSTS = Set.of("10.0.1.50", "10.0.1.51");
private static final Set<String> ALLOWED_PARAMS = Set.of("useSSL", "serverTimezone", "characterEncoding");

public Connection safeConnect(String host, String dbName, String user, String pass) {
    if (!ALLOWED_HOSTS.contains(host)) throw new SecurityException("host not allowed");
    // JDBC URL 由代码拼接，只允许白名单 host
    String url = "jdbc:mysql://" + host + ":3306/" + dbName + "?useSSL=true";
    return DriverManager.getConnection(url, user, pass);
}

// ✅ 正确：解析并验证每个参数
public boolean isValidJdbcUrl(String url) {
    // 1. 必须是我们支持的数据库类型
    if (!url.startsWith("jdbc:mysql://") && !url.startsWith("jdbc:postgresql://")) return false;
    // 2. 解析 URL，拒绝黑名单参数
    String lowerUrl = url.toLowerCase();
    for (String bad : List.of("autodeserialize", "socketfactory", "sslfactory",
        "clientrerouteserverlistjndiname", "init=", "allowloadlocalinfile")) {
        if (lowerUrl.contains(bad)) return false;
    }
    return true;
}
```

---

## 利用前置条件

JDBC 连接串注入的利用需要综合判断：

| 条件 | 判定 |
|------|------|
| JDBC URL 完全用户可控 | 🔴 极高风险 |
| URL 部分可控（host 不可控但参数可控） | 🟠 高风险 |
| Classpath 有 gadget 链（Fastjson/CC/AspectJWeaver） | 🔴 极大增加 RCE 可能 |
| 高版本 Java（JDK > 8u191 trustURLCodebase=false） | 🟡 降低 RMI/JNDI 利用难度 |
| 仅内网可达 | 🟡 降为中危 |
| 需管理员权限 | 🟡 降为中危 |
