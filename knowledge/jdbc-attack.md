# JDBC Connection String Injection — Judgment Manual

## Trigger
`sinks-inventory.json` contains `jdbc-url-injection` category sinks, OR code has `DriverManager.getConnection(url)` where `url` originates from HTTP.

**This is NOT SQL injection.** No SQL statement needed. The JDBC URL itself triggers driver-level RCE/deserialization/file-read.

## Confirmation Checklist

1. **Is the JDBC URL user-controllable?** — Trace the `url` parameter of `getConnection()`/`setUrl()` back. Full control = critical. Partial control (params only) = still high risk.
2. **Which database driver?** — Check pom.xml for `mysql-connector-java`, `postgresql`, `h2`, `db2jcc`, `mariadb-java-client`, `sqlite-jdbc`.
3. **Classpath gadget available?** — Fastjson/CommonsCollections/AspectJWeaver on classpath enables MySQL `autoDeserialize` RCE.
4. **JDK version?** — `< 8u191` allows JNDI/RMI class loading. `>= 8u191` needs local gadget chain.

## Driver Attack Table

| DB Driver | Dangerous Param | Effect | Requires |
|-----------|----------------|--------|----------|
| MySQL | `autoDeserialize=true` | Deserialization RCE | Classpath gadget |
| MySQL | `allowLoadLocalInfile=true` | Arbitrary file read | Attacker's MySQL server |
| MySQL | `detectCustomCollations=true` | Deserialization RCE | Classpath gadget |
| PostgreSQL | `socketFactory=evil.Class` | Class instantiation → RCE | Class on classpath |
| PostgreSQL | `sslfactory=evil.Class` | Class instantiation → RCE | Class on classpath |
| PostgreSQL | `loggerLevel=debug&loggerFile=/path` | Arbitrary file write | — |
| H2 | `INIT=RUNSCRIPT FROM 'http://...'` | Remote script RCE | H2 console/jdbc |
| DB2 | `clientRerouteServerListJNDIName=ldap://` | JNDI injection | — |
| SQLite | `load_extension` | Native library load | — |

## Code Pattern Recognition

### Vulnerable
```java
// Full URL from HTTP parameter → test connection endpoint
@PostMapping("/datasource/test")
public Result test(@RequestBody DataSourceDto dto) {
    Connection conn = DriverManager.getConnection(dto.getUrl(), dto.getUser(), dto.getPwd());
}

// Tenant-controlled JDBC URL from DB config
String url = tenantConfig.getJdbcUrl();  // from user input
DruidDataSource ds = new DruidDataSource();
ds.setUrl(url);
```

### Safe / False Positive
```java
// Hardcoded URL
DriverManager.getConnection("jdbc:mysql://localhost/db", user, pass);  // SAFE

```

## Exploitability Assessment

| Factor | High | Medium | Low |
|--------|------|--------|-----|
| URL control | Full URL | Params only | Host only |
| Auth | No auth | User login | Admin |
| Driver + version | MySQL/PG/H2 with known CVE | Old version | Latest patched |
| Egress to attacker | Unrestricted | Possible | Strict firewall |

## Key Distinction

JDBC URL injection ≠ SQL injection:
- **SQL injection**: malicious input in SQL statement strings → DB executes wrong query
- **JDBC URL injection**: malicious connection parameters → driver performs RCE/file-read during connection setup

Both can co-exist in the same codebase. Flag them separately.
