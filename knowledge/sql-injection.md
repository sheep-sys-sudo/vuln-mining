# SQL Injection — Judgment Manual

## Trigger
`sinks-inventory.json` contains `sql-injection` category sinks, OR baseline.json has data flows ending at `java.sql.Statement.execute*`.

## Confirmation Checklist

1. **Is the SQL string concatenated from user input?** — Follow the data flow path back. If any segment comes from `getParameter()`/`getPara()`/`@RequestParam`/request body, it's a candidate.
2. **Is it PreparedStatement with bind variables?** — `PreparedStatement` + `ps.setString(1, input)` is safe. Only flag if the *query string itself* is built with `+` before reaching `prepareStatement()`.
3. **MyBatis `${}` vs `#{}`** — `${}` is string substitution = injectable. `#{}` is parameterized = safe. Check Mapper XML and annotations.
4. **ORDER BY / GROUP BY / LIKE wildcards** — Even with PreparedStatement, ORDER BY columns can't be parameterized in JDBC. `"ORDER BY " + input` with no whitelist = injectable.

## Code Pattern Recognition

### Vulnerable
```java
// Direct concatenation → Statement
String sql = "SELECT * FROM users WHERE name='" + request.getParameter("name") + "'";
stmt.execute(sql);

// MyBatis ${} （string substitution）
@Select("SELECT * FROM users WHERE name='${name}'")

// ORDER BY concatenation （no whitelist）
String sql = "SELECT * FROM users ORDER BY " + orderBy;
```

### Safe / False Positive
```java
// PreparedStatement with bind
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name=?");
ps.setString(1, name);  // SAFE

// MyBatis #{}
@Select("SELECT * FROM users WHERE name=#{name}")  // SAFE

// Whitelist ORDER BY
if (!ALLOWED_COLUMNS.contains(orderBy)) throw new Exception();
```

## Exploitability Assessment

| Factor | High | Medium | Low |
|--------|------|--------|-----|
| Auth required | No auth | User login | Admin-only |
| DB user privileges | root/sa | dbo | Read-only |
| Error messages | Detailed SQL error | Generic 500 | Silent fail |
| UNION possible | Yes | — | ORDER BY only |

## Framework-Specific Notes

- **JFinal**: `Db.find(sql, params)` — check if first arg uses `+`. `Db.queryString()` is always string-concat.
- **MyBatis Plus**: `${ew.customSqlSegment}` in XML mappers is injectable if `ew` is user-controlled.
- **Hibernate HQL**: `createQuery("FROM User WHERE name=" + input)` — HQL injection, different from SQL but same principle.
- **JDBC Template**: `jdbcTemplate.queryForList(sql)` where sql is concatenated — as injectable as raw Statement.
