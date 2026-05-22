# Joern CPG Query Reference

Complete reference for writing Joern CPG query scripts for Java vulnerability discovery.

---

## CRITICAL RULES

### 1. `def` NOT `val` for Traversals

Joern Traversals are iterators consumed on first use.

```scala
// WRONG - val caches, .size consumes, reachableBy sees empty traversal
val source = cpg.call.methodFullName("...")
println(source.size)  // consumes source!
if (source.size > 0) { }  // source is now EMPTY

// CORRECT - def recomputes fresh
def source = cpg.call.methodFullName("...")

// ALSO OK - materialize with .l
val sourceList = cpg.call.methodFullName("...").l
```

### 2. `cpg` is GLOBAL, NOT a parameter

```scala
// WRONG
@main def main(cpg: Cpg): Unit

// RIGHT
@main def main()
```

### 3. NO `Traversal[?]` type annotations

`Traversal` type is NOT exposed by `import io.shiftleft.semanticcpg.language._`. Inline traversals directly.

### 4. `reachableByFlows` returns Path objects

Use `path.elements.l` to get nodes. First element = source, last = sink.

### 5. Joern mixes `[INFO]` logs with stdout

Always use `scripts/extract_json.py` post-processing:
```bash
joern --script query.sc cpg.bin | python scripts/extract_json.py --stdin
# or
joern --script query.sc cpg.bin > raw.json
python scripts/extract_json.py raw.json
```

---

## Joern Shell Commands

```
joern <cpg.bin>                           # interactive shell
joern --script query.sc <cpg.bin>         # run script
joern --script query.sc --param key=val   # with params
importCode(inputPath="./src", projectName="x")  # import within shell
close                                     # close project
```

---

## CPG Node Types

| Step | Returns | Description |
|------|--------|-------------|
| `cpg.method` | METHOD | Function/method declarations |
| `cpg.call` | CALL | Call sites (method invocations) |
| `cpg.argument` | ARGUMENT | Actual arguments to calls |
| `cpg.parameter` | PARAMETER | Formal parameters of methods |
| `cpg.local` | LOCAL | Local variable declarations |
| `cpg.literal` | LITERAL | String/number constants |
| `cpg.identifier` | IDENTIFIER | Variable references |
| `cpg.member` | MEMBER | Class/struct member fields |
| `cpg.methodReturn` | METHOD_RETURN | Formal return of a method |
| `cpg.typeDecl` | TYPE_DECL | Class/interface declarations |
| `cpg.file` | FILE | Source file nodes |
| `cpg.controlStructure` | CONTROL_STRUCTURE | If/for/while/switch/etc. |

---

## Core Traversal Steps

### Filtering

```scala
cpg.method.name("main")                  // exact match
cpg.method.name(".*get.*")               // regex match
cpg.call.code(".*password.*")            // regex on source code
cpg.method.filter(_.isExternal == false) // predicate filter
cpg.call.where(_.argument.code("42"))    // sub-traversal filter
cpg.method.whereNot(_.isExternal(true))  // negation
cpg.method.where(_.name("foo")).and(_.isExternal(false))  // combinator
```

### AST Traversal

```scala
.astParent      // up one level in AST
.astChildren    // down one level
.astSiblings    // siblings
.method         // enclosing method of a node
```

### Call Graph Traversal

```scala
.callee         // methods called BY the traversed nodes
.caller         // methods that call the traversed nodes
.callIn         // call sites where traversed nodes are called
.callOut        // call sites made by traversed nodes
.inCall         // surrounding call site
```

### Property Access

| Property | Description |
|----------|-------------|
| `.name` | Simple name (e.g., "exec") |
| `.code` | Source code string |
| `.fullName` | Fully qualified name with signature |
| `.lineNumber` | Source line number |
| `.isExternal` | Whether external/stubbed |
| `.typeFullName` | Full type name |

---

## Data Flow API

```scala
// Define source/sink with def (NOT val)
def source = cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getParameter:.*")
def sink = cpg.call.methodFullName("java.lang.Runtime.exec:.*")

// Check reachability
sink.reachableBy(source).size > 0

// Get full paths
sink.reachableByFlows(source).l.foreach { path =>
  val elems = path.elements.l
  println(s"Source: ${elems.headOption.map(_.code).getOrElse("?")}")
  println(s"Sink: ${elems.lastOption.map(_.code).getOrElse("?")}")
}

// Without helper functions - inline only (no Traversal type params!)
def sourceL1 = cpg.call.methodFullName("...")
def sourceL2 = cpg.call.methodFullName("...") ++ cpg.parameter.where(_.annotation.name(".*RequestParam.*"))
sinkCmd.reachableByFlows(sourceL1).foreach { p => /* ... */ }
```

---

## Java Source Patterns

### HTTP Servlet

```scala
cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getParameter:java.lang.String(java.lang.String)")
cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getParameterValues:.*")
cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getParameterMap:.*")
cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getHeader:.*")
cpg.call.methodFullName("javax.servlet.ServletRequest.getInputStream:.*")
cpg.call.methodFullName("javax.servlet.ServletRequest.getReader:.*")
cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getQueryString:.*")
cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getCookies:.*")
```

### Spring MVC

```scala
cpg.parameter.where(_.annotation.name(".*RequestParam.*"))
cpg.parameter.where(_.annotation.name(".*RequestBody.*"))
cpg.parameter.where(_.annotation.name(".*PathVariable.*"))
cpg.parameter.where(_.annotation.name(".*RequestHeader.*"))
cpg.parameter.where(_.annotation.name(".*CookieValue.*"))
cpg.parameter.typeFullName(".*MultipartFile.*")
```

### Other Input Sources

```scala
cpg.call.methodFullName("java.io.FileInputStream:<init>.*")     // File reads
cpg.call.methodFullName("java.nio.file.Files.readAllBytes:.*")
cpg.call.methodFullName("java.net.Socket.getInputStream:.*")   // Network
cpg.call.methodFullName("java.net.URL.openStream:.*")
cpg.call.methodFullName("java.util.Scanner.nextLine:.*")       // Console
cpg.call.methodFullName("java.io.BufferedReader.readLine:.*")
cpg.call.methodFullName("java.lang.System.getProperty:.*")     // System/env
cpg.call.methodFullName("javax.naming.Context.lookup:.*")      // JNDI (Log4Shell)
cpg.call.methodFullName("java.sql.ResultSet.getString:.*")     // DB results
```

---

## Java Sink Patterns

### SQL Injection

```scala
// Raw JDBC Statement (HIGH YIELD)
cpg.call.methodFullName("java.sql.Statement.executeQuery:.*")
cpg.call.methodFullName("java.sql.Statement.execute:.*")
cpg.call.methodFullName("java.sql.Statement.executeUpdate:.*")
cpg.call.methodFullName("java.sql.Statement.addBatch:.*")
// PreparedStatement (check for string concat before prepareStatement)
cpg.call.methodFullName("java.sql.Connection.prepareStatement:.*")
// Spring JdbcTemplate
cpg.call.methodFullName("org.springframework.jdbc.core.JdbcTemplate.query:.*")
cpg.call.methodFullName("org.springframework.jdbc.core.JdbcTemplate.execute:.*")
// JPA native queries
cpg.call.methodFullName("javax.persistence.EntityManager.createNativeQuery:.*")
// MyBatis
cpg.call.methodFullName("org.apache.ibatis.session.SqlSession.selectOne:.*")
```

### Command Injection

```scala
cpg.call.methodFullName("java.lang.Runtime.exec:.*")
cpg.call.methodFullName("java.lang.ProcessBuilder.start:.*")
cpg.call.methodFullName("groovy.lang.GroovyShell.evaluate:.*")
```

### SSRF

```scala
cpg.call.methodFullName("java.net.URL.openConnection:.*")
cpg.call.methodFullName("java.net.URL.openStream:.*")
cpg.call.methodFullName("org.apache.http.client.HttpClient.execute:.*")
cpg.call.methodFullName("okhttp3.OkHttpClient.newCall:.*")
cpg.call.methodFullName("org.springframework.web.client.RestTemplate.getForObject:.*")
cpg.call.methodFullName("org.springframework.web.client.RestTemplate.exchange:.*")
```

### Deserialization

```scala
cpg.call.methodFullName("java.io.ObjectInputStream.readObject:.*")
cpg.call.methodFullName("com.fasterxml.jackson.databind.ObjectMapper.readValue:.*")
cpg.call.methodFullName("com.thoughtworks.xstream.XStream.fromXML:.*")
// Fastjson (check version -- 2.x autoType disabled by default)
cpg.call.methodFullName("com.alibaba.fastjson.JSON.parseObject:.*")
cpg.call.methodFullName("com.alibaba.fastjson.JSONObject.parseObject:.*")
```

### Expression Injection (HIGHEST PRIORITY for blind spot audit)

Expression sinks almost NEVER show data flows from HTTP sources. Always manually audit ALL eval() sinks.

```scala
cpg.call.methodFullName("javax.script.ScriptEngine.eval:.*")            // Nashorn/GraalVM
cpg.call.methodFullName("javax.script.CompiledScript.eval:.*")
cpg.call.methodFullName("org.springframework.expression.Expression.getValue:.*")  // SpEL
cpg.call.methodFullName("org.springframework.expression.spel.standard.SpelExpressionParser.parseExpression:.*")
cpg.call.methodFullName("org.apache.commons.jexl3.JexlExpression.evaluate:.*")    // JEXL
cpg.call.methodFullName("org.mvel2.MVEL.eval:.*")                                // MVEL
cpg.call.methodFullName("ognl.Ognl.getValue:.*")                                  // OGNL
cpg.call.methodFullName("javax.el.ELProcessor.eval:.*")                           // EL
cpg.call.methodFullName("bsh.Interpreter.eval:.*")                               // Beanshell
```

### Template / XSS / File Write / Dangerous

```scala
// Template
cpg.call.methodFullName("freemarker.template.Template.process:.*")
cpg.call.methodFullName("org.thymeleaf.TemplateEngine.process:.*")
// File Write
cpg.call.methodFullName("java.io.FileOutputStream.<init>.*")
cpg.call.methodFullName("java.nio.file.Files.write:.*")
cpg.call.methodFullName("java.nio.file.Files.copy:.*")
// Reflection
cpg.call.methodFullName("java.lang.reflect.Method.invoke:.*")
cpg.call.methodFullName("java.lang.Class.forName:.*")
```

---

## Source Tier System

| Tier | Examples | Attack Value |
|------|----------|-------------|
| L1 | `getInputStream()`, `@RequestBody String`, `getReader()` | HIGH -- attacker controls full value |
| L2 | `getParameter(name)`, `@RequestParam`, `@PathVariable` | MEDIUM -- limited charset but injectable |
| L3 | `getIntParameter(name)`, `getBoolParameter(name)` | LOW -- type coercion kills most injection |

---

## baseline.json Output Format

```json
{
  "project": "project-name",
  "framework": "detected-framework",
  "timestamp": "2026-05-14T00:00:00Z",
  "flows": [
    {
      "id": "flow-001",
      "source": { "code": "request.getParameter(\"userId\")", "method": "com.example.UserController.getUser", "line": 42, "type": "HTTP parameter" },
      "sink": { "code": "stmt.executeQuery(sql)", "method": "com.example.UserDao.findUser", "line": 88, "type": "SQL execution" },
      "path": ["request.getParameter(\"userId\")", "String userId = param", "stmt.executeQuery(sql)"],
      "confidence": "high"
    }
  ]
}
```

---

## Common Errors

| Symptom | Cause | Fix |
|---------|-------|-----|
| Query returns empty | Wrong method signature | `cpg.call.name("getParameter").methodFullName.l` to find exact names |
| reachableBy returns 0 silently | `val` consumed by `.size` | Use `def` instead of `val` |
| reachableByFlows fails to compile | `.path` is wrong API | Use `.elements.l` on Path objects |
| ClassCastException | Mismatched node types | Add `.isCall`/`.isMethod` filter |
| `@main def main(cpg: Cpg)` fails | cpg is global | Use `@main def main()` |
| `.method.fullName.headOption` gives `Char` | `.headOption` on String = `Option[Char]` | Use `.method.fullName` directly |
