# Component CVE — Judgment Manual

## Trigger
Always checked during Pre-Phase (before data flow). Scan `pom.xml` against `references/component-cve-rules.yaml`.

## Process

1. **Scan pom.xml** with high-priority regex patterns (see below)
2. **Verify version** — check `pom.xml` parent, properties, and dependency management
3. **Check exploit preconditions** — Is the vulnerable feature actually used? (e.g., Log4Shell needs LOG4J_FORMAT_MSG_NO_LOOKUPS=false, Shiro CVE needs Spring integration)
4. **Assess exploitability** — Is the vulnerable endpoint reachable? Auth required?

## Priority Scan Patterns

Grep pom.xml for these first:

```bash
grep -nE \
  -e 'log4j-core.*2\.(0|1[0-4])\.' \
  -e 'fastjson.*1\.2\.' \
  -e 'shiro-core.*1\.[0-8]\.' \
  -e 'jackson-databind.*2\.(0|1[0-2])\.' \
  -e 'commons-collections.*3\.' \
  -e 'spring-beans.*5\.(3\.(0|1[0-7])|2\.(0|1[0-9]))' \
  -e 'struts2-core.*2\.[0-5]\.' \
  -e 'xstream.*1\.[0-4]\.' \
  -e 'snakeyaml.*1\.(0|3[0-2])' \
  -e 'h2.*[12]\.0\.' \
  -e 'postgresql.*42\.[0-3]\.[0-2]' \
  -e 'mysql-connector-j.*8\.0\.[0-3]' \
  pom.xml
```

## Most Exploitable (flag immediately)

| Component | Version | CVE | Effect | Precondition |
|-----------|---------|-----|--------|-------------|
| Log4j2 | 2.0-2.14.1 | CVE-2021-44228 | RCE via `${jndi:ldap://}` | Any logged user input |
| Fastjson | ≤1.2.80 | CVE-2022-25845 | Deserialization RCE | `parseObject(input)` without class |
| Shiro | < 1.5.2 | CVE-2020-1957 | Auth bypass → RCE endpoints | Spring controller |
| Struts2 | ≤2.5.25 | S2-061 | OGNL RCE | Any Struts action |
| H2 | ≤2.0.206 | CVE-2022-23221 | Remote script RCE | H2 console exposed |
| PostgreSQL JDBC | ≤42.3.2 | CVE-2022-21724 | RCE via socketFactory | User-controlled JDBC URL |
| XStream | ≤1.4.17 | CVE-2021-39139+ | Deserialization RCE | `fromXML(userInput)` |

## Precondition Verification

A CVE match in pom.xml does NOT automatically = exploitable. Must verify:

1. **Is the vulnerable feature active?** — Log4Shell needs LOG4J_FORMAT_MSG_NO_LOOKUPS not set. Shiro bypass needs Spring controller.
2. **Is the vulnerable endpoint reachable?** — H2 console might be bound to localhost. XStream might only parse trusted XML.
3. **Are mitigations in place?** — WAF, reverse proxy normalization, security manager.
4. **Classpath requirements** — Fastjson gadget needs CC/Spring on classpath. JDK version matters.

## Version Aliasing Trap

Maven property substitution can hide real versions:
```xml
<properties>
  <fastjson.version>1.2.47</fastjson.version>  <!-- actual version here -->
</properties>
<dependency>
  <version>${fastjson.version}</version>  <!-- grep won't match here -->
</dependency>
```
Always compute resolved versions from properties.

## JDBC Driver CVEs

These are flagged even when JDBC URL injection isn't the primary finding — the vulnerable driver *enables* exploitation if URL injection is found later:

| Driver | Vuln Version | CVE | Attack |
|--------|-------------|-----|--------|
| PostgreSQL | ≤42.3.2 | CVE-2022-21724 | socketFactory RCE |
| MySQL | ≤8.0.34 | CVE-2023-22102 | File read |
| MariaDB | ≤3.0.8 | CVE-2022-42009 | RCE |
| SQLite | ≤3.41.2.1 | CVE-2023-32697 | RCE |
| DB2 | 10-11.5 | CVE-2024-31880 | JNDI injection |
