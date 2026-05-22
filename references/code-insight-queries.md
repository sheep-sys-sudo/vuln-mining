# Joern Code Insight -- Supplementary Query Patterns

Deep-dive queries for caller analysis, sanitizer detection, type tracking, auth guards, and configuration analysis. Used during Phase 3 (AI Analysis) and Phase 4 (Blind Spot Audit) of the vulnerability mining workflow.

**HARD RULE**: In Phase 4 blind spot audit, exhaust CPG queries (caller chain, argument source, sanitizer check) BEFORE opening source files. The CPG traces across 20+ files in seconds.

---

## 1. Caller Analysis

### Find all callers of a method

```scala
@main def main() = {
  import upickle.default._
  case class CallerInfo(caller: String, file: String, line: Int)
  implicit val rw: ReadWriter[CallerInfo] = macroRW

  val results = cpg.method.name("targetMethodName").caller.map { caller =>
    CallerInfo(caller.fullName, caller.file.name.l.headOption.getOrElse(""),
      caller.lineNumber.map(_.toInt).getOrElse(-1))
  }.l
  println(write(results, indent = 2))
}
```

### Find what arguments are passed to a method

```scala
@main def main() = {
  import upickle.default._
  case class ArgInfo(code: String, arguments: List[String], caller: String, line: Int)
  implicit val rw: ReadWriter[ArgInfo] = macroRW

  val results = cpg.call.name("targetMethodName").map { c =>
    ArgInfo(c.code, c.argument.code.l, c.method.fullName.headOption.getOrElse(""),
      c.lineNumber.map(_.toInt).getOrElse(-1))
  }.l
  println(write(results, indent = 2))
}
```

### Find all callers in the call chain (recursive, up to 5 levels)

```scala
@main def main() = {
  cpg.method.name("dangerousSink").repeat(_.caller)(_.times(5)).name.dedup.l.foreach(println)
}
```

---

## 2. Sanitizer Detection

### Check for sanitizer/validation calls

```scala
@main def main() = {
  val sanitizerPatterns = List(
    ".*escape.*", ".*encode.*", ".*sanitize.*", ".*validate.*",
    ".*filter.*", ".*clean.*", ".*normalize.*", ".*strip.*",
    ".*HtmlUtils.*", ".*URLEncoder.*", ".*StringEscapeUtils.*",
    ".*ESAPI.*", ".*AntiSamy.*", ".*PreparedStatement.*"
  )
  sanitizerPatterns.foreach { pattern =>
    cpg.call.name(pattern).l.foreach { c =>
      println(s"${c.code} @ ${c.file.name.l.headOption.getOrElse("?")}:${c.lineNumber.getOrElse(-1)}")
    }
  }
}
```

### Check for input validation annotations (Spring/Jakarta)

```scala
@main def main() = {
  List("@Valid", "@Validated", "@NotNull", "@NotEmpty",
       "@Size", "@Min", "@Max", "@Pattern", "@Email").foreach { name =>
    cpg.parameter.where(_.annotation.name(name)).l.foreach { p =>
      println(s"$name | ${p.code} | ${p.method.fullName.headOption.getOrElse("")}")
    }
  }
}
```

---

## 3. Type Tracking

### Track the type of a parameter through assignments

```scala
@main def main() = {
  import upickle.default._
  case class TypeInfo(code: String, typeFullName: String, assignedFrom: List[String],
    method: String, line: Int)
  implicit val rw: ReadWriter[TypeInfo] = macroRW

  val results = cpg.identifier.name("userInput").map { id =>
    TypeInfo(id.code, id.typeFullName, id.assignment.code.l,
      id.method.fullName.headOption.getOrElse(""), id.lineNumber.map(_.toInt).getOrElse(-1))
  }.l
  println(write(results, indent = 2))
}
```

### Track how a return value propagates through multiple calls

```scala
@main def main() = {
  cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getParameter:.*")
    .repeat(_.inCall.method.callee)(_.times(3))
    .map(n => s"${n.label} | ${n.code}")
    .l.foreach(println)
}
```

---

## 4. Authorization & Guard Detection

### Find endpoints missing auth annotations

```scala
@main def main() = {
  import upickle.default._
  case class AuthGap(endpoint: String, file: String, line: Int,
    authAnnotations: List[String], isPublic: Boolean)
  implicit val rw: ReadWriter[AuthGap] = macroRW

  def endpoints = cpg.method.where(_.annotation.name(".*(GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping).*"))

  val results = endpoints.map { m =>
    val allAnns = m.annotation.name.l ++ m.typeDecl.annotation.name.l
    val authAnns = allAnns.filter(a =>
      a.contains("LoginCheck") || a.contains("PreAuthorize") || a.contains("RequireLogin") ||
      a.contains("Auth") || a.contains("Permission") || a.contains("Role"))
    AuthGap(s"${m.typeDecl.fullName.headOption.getOrElse("?")}.${m.name.headOption.getOrElse("?")}",
      m.file.name.l.headOption.getOrElse(""), m.lineNumber.map(_.toInt).getOrElse(-1), authAnns, authAnns.isEmpty)
  }.l

  println(write(results, indent = 2))
}
```

### Find if a specific sink method has authorization checks in callers

```scala
@main def main() = {
  cpg.method.name("deleteUser").caller.l.foreach { caller =>
    val hasAuthCheck = caller.astChildren.isControlStructure.code(".*isAuthenticated.*|.*hasRole.*|.*isAuthorized.*").size > 0
    println(s"Caller: ${caller.fullName} | Has auth check: $hasAuthCheck")
  }
}
```

---

## 5. Configuration Analysis

### Find hardcoded secrets/credentials

```scala
@main def main() = {
  cpg.literal.code(".*password.*|.*secret.*|.*apiKey.*|.*token.*|.*passwd.*").map { lit =>
    ujson.Obj("code" -> lit.code, "method" -> lit.method.fullName.headOption.getOrElse(""),
      "file" -> lit.file.name.l.headOption.getOrElse(""), "line" -> lit.lineNumber.map(_.toInt).getOrElse(-1))
  }.toJson |> println
}
```

### Find CORS/security misconfiguration

```scala
@main def main() = {
  cpg.call.code(".*Access-Control-Allow-Origin.*\\*.*|.*setAllowedOrigins.*\\*.*|.*disable.*csrf.*|.*trustAll.*").map { c =>
    ujson.Obj("issue" -> "Security misconfig", "code" -> c.code,
      "file" -> c.file.name.l.headOption.getOrElse(""), "line" -> c.lineNumber.map(_.toInt).getOrElse(-1))
  }.toJson |> println
}
```

---

## 6. Method Body Analysis

### Full source of a method

```scala
cpg.method.fullName("com.example.UserDao.findUser:.*").dump.l
```

### All calls made within a method

```scala
@main def main() = {
  cpg.method.name("handleRequest").callOut.map { c =>
    ujson.Obj("callee" -> c.name, "call_code" -> c.code, "line" -> c.lineNumber.map(_.toInt).getOrElse(-1))
  }.toJson |> println
}
```

---

## 7. Data Flow Refinement

### Narrow: does SPECIFIC source reach SPECIFIC sink?

```scala
@main def main() = {
  val src = cpg.call.methodFullName("javax.servlet.http.HttpServletRequest.getParameter:.*")
    .where(_.argument(1).code("\"userId\""))
  val snk = cpg.call.methodFullName("java.sql.Statement.executeQuery:.*")
  snk.reachableByFlows(src).l.foreach { flow =>
    flow.elements.l.foreach(n => println(s"[${n.label}] ${n.code} @ line ${n.lineNumber}"))
  }
}
```

---

## 8. Anomaly Detection

### Find methods with large cyclomatic complexity (>10 branches = higher bug surface)

```scala
@main def main() = {
  cpg.method.isExternal(false).filter(m => m.controlStructure.size > 10).map { m =>
    ujson.Obj("method" -> m.fullName, "complexity" -> m.controlStructure.size,
      "file" -> m.file.name.l.headOption.getOrElse(""))
  }.toJson |> println
}
```
