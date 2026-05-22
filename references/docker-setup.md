# Docker Environment Setup (Background Track)

Run in parallel with CPG audit. Launched at PRE-0 as a background agent. Must be ready by Phase 5 for PoC verification.

## Philosophy

Reproduce the **real deployment environment**, not a simplified one. The CTF pattern:
- Use the actual servlet container (Tomcat 8/9), not `java -jar`
- Build-time sed for config fixes (DB host → compose service name)
- Health check + `depends_on: condition: service_healthy` — no blind sleep
- Project's own SQL init files mounted directly — MySQL auto-executes
- Single `docker-compose up` brings everything up

## Output Structure

```
result/<project>/docker/
├── Dockerfile
├── docker-compose.yml
├── database/
│   ├── init.sql          ← copy from project's doc/ or resources/
│   └── run-ignore-error.sh ← optional wrapper
└── repack.sh             ← if using exploded WAR
```

## Step-by-Step

### D-0: Detect Deployment Type

```bash
# Check packaging
grep '<packaging>' pom.xml
# war → Tomcat Servlet container (most common for legacy projects)
# jar  → Spring Boot embedded (modern projects)

# Check Java version
grep '<java.version>\|<source>\|<target>\|maven.compiler' pom.xml | head -5

# Check required services
grep -E 'mysql|redis|mongodb|rabbitmq|elasticsearch' pom.xml | sort -u
```

### D-1: Find DB Init SQL

```bash
# Locate all SQL init files
find . -name "*.sql" -not -path "./.git/*" | head -20
# Usually in: doc/, src/main/resources/, database/, sql/
# Copy the largest/most recent one → database/init.sql
```

### D-2: Find DB Config to Patch

```bash
# Find config files that hardcode DB host
grep -rn "127.0.0.1\|localhost" --include="*.properties" --include="*.xml" src/main/resources/ | grep -i "url\|jdbc\|host\|address"
```

These must be patched at build-time to use the compose service name (`mysql`, `db`, etc.).

### D-3: Write Dockerfile

**Template — WAR project (Tomcat):**

```dockerfile
FROM tomcat:8.5-jdk8-temurin

ARG MYSQL_HOST=mysql

# Non-root user
RUN set -eux; \
    groupadd -r app; \
    useradd -r -g app -d /home/app -m -s /usr/sbin/nologin app; \
    chown -R app:app /usr/local/tomcat

# Exploded WAR (if using repack approach)
COPY app/ /tmp/app/
RUN set -eux; \
    rm -rf /usr/local/tomcat/webapps/*; \
    sed -i "s|127.0.0.1|${MYSQL_HOST}|g" /tmp/app/WEB-INF/classes/dbconfig.properties; \
    sed -i "s|localhost|${MYSQL_HOST}|g" /tmp/app/WEB-INF/classes/dbconfig.properties; \
    mv /tmp/app /usr/local/tomcat/webapps/ROOT

# Or — pre-built WAR:
# COPY target/*.war /usr/local/tomcat/webapps/ROOT.war

EXPOSE 8080
USER app
```

**Template — Spring Boot JAR:**

```dockerfile
FROM openjdk:8-jre-slim

ARG MYSQL_HOST=mysql

RUN set -eux; \
    groupadd -r app; \
    useradd -r -g app -d /home/app -m -s /usr/sbin/nologin app

COPY target/*.jar /home/app/app.jar

# Spring Boot uses env vars or --spring.datasource.url override
EXPOSE 8080
USER app
ENTRYPOINT ["java", "-jar", "/home/app/app.jar", \
    "--spring.datasource.url=jdbc:mysql://${MYSQL_HOST}:3306/app?useSSL=false"]
```

### D-4: Write docker-compose.yml

```yaml
services:
  mysql:
    image: mysql:5.7
    environment:
      MYSQL_ROOT_PASSWORD: "123456"
      MYSQL_DATABASE: app
    volumes:
      - ./database/init.sql:/init.sql:ro
      - ./database/run-ignore-error.sh:/docker-entrypoint-initdb.d/run.sh:ro
    healthcheck:
      test: ["CMD", "mysqladmin", "ping", "-h", "localhost", "-uroot", "-p123456"]
      interval: 5s
      timeout: 5s
      retries: 10

  app:
    build:
      context: .
      args:
        MYSQL_HOST: mysql
    ports:
      - "8080:8080"
    depends_on:
      mysql:
        condition: service_healthy
```

### D-5: Write run-ignore-error.sh (MySQL init wrapper)

MySQL's `docker-entrypoint-initdb.d` fails the container if any SQL statement errors. Legacy project SQL often has minor errors. Wrap:

```bash
#!/bin/bash
set +e
mysql -uroot -p123456 app < /init.sql 2>/dev/null
exit 0
```

### D-6: Write repack.sh (if using exploded WAR)

```bash
#!/bin/sh
set -eu
rm -f app.war
(cd app && zip -rq ../app.war .)
echo "Repacked: app.war"
```

### D-7: Build & Verify

```bash
# 1. Build
docker-compose up -d --build

# 2. Wait for healthy (compose health check handles this)
docker-compose logs -f app | head -50

# 3. Quick smoke test
curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/

# 4. Check for startup errors
docker-compose logs app | grep -i "error\|exception\|failed" | head -20
```

## Verification Checklist

Before reporting Docker env as "ready":
- [ ] `docker-compose ps` shows both services healthy
- [ ] App responds with HTTP 200 (or 302 to login — both OK)
- [ ] DB connection established (no "connection refused" in logs)
- [ ] Login page or API endpoint accessible
- [ ] File upload / other vuln endpoints accessible

## Common Issues

| Symptom | Likely cause | Fix |
|---------|-------------|-----|
| "Connection refused" to MySQL | DB not ready when app starts | `depends_on: condition: service_healthy` |
| MySQL container crashes | Init SQL has errors | Wrap in `set +e; ...; exit 0` |
| 404 on all URLs | WAR context path wrong | Check if project expects `/jeecg/` or `/ROOT/` |
| ClassNotFoundException | Missing deps in POM scope=provided | Add to Tomcat lib or repackage |
| OutOfMemoryError | Tomcat default heap too small | Add `CATALINA_OPTS: -Xmx512m` to compose env |
