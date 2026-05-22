# Expression Injection — Judgment Manual

## Trigger
`sinks-inventory.json` contains `expression-injection` category: `ScriptEngine.eval()`, `Expression.getValue()`, `SpelExpressionParser.parseExpression()`, `MVEL.eval()`, `Ognl.getValue()`, `JexlExpression.evaluate()`.

## Confirmation Checklist

1. **What engine?** — SpEL (Spring), OGNL (Struts2/old MyBatis), MVEL (Drools), JEXL (Apache Commons JEXL), Nashorn/GraalVM (JS engine), Groovy Shell. Each has different syntax and known exploits.
2. **What is being evaluated?** — The expression string itself, OR a context variable? If `eval("#userinput")` — expression injection. If `eval(template, vars)` where vars come from user — template injection (different attack).
3. **Where does the expression string come from?** — Direct HTTP param = critical. DB-stored template with user-controlled substitution = second-order. Config file only = safe.
4. **What's the evaluation context?** — SpEL: can it access `T(java.lang.Runtime)`? Nashorn: can it access `java.lang.ProcessBuilder`? MVEL: can it use `Runtime.getRuntime()`?

## Code Pattern Recognition

### Vulnerable
```java
// Direct eval of user input
ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");
engine.eval(request.getParameter("script"));  // RCE

// SpEL from HTTP param
SpelExpressionParser parser = new SpelExpressionParser();
Expression exp = parser.parseExpression(request.getParameter("expr"));
exp.getValue(ctx);  // RCE via T(java.lang.Runtime).getRuntime().exec('cmd')

// MVEL from HTTP
MVEL.eval(request.getParameter("expr"), vars);

// Groovy Shell
GroovyShell shell = new GroovyShell();
shell.evaluate(request.getParameter("script"));
```

### Safe / False Positive
```java
// Static expression from string literal
parser.parseExpression("1 + 2").getValue();  // SAFE (hardcoded)

// Expression from config file (not user-controllable)
String expr = config.getProperty("discount.rule");  // SAFE if config is server-only
MVEL.eval(expr, order);  // Still worth flagging as risk

// Template engine (not expression injection)
templateEngine.process("template.html", vars);  // Different attack class
```

## Engine-Specific Payloads

| Engine | RCE Payload | Constraints |
|--------|------------|-------------|
| SpEL | `T(java.lang.Runtime).getRuntime().exec('cmd')` | No sandbox by default |
| OGNL | `@java.lang.Runtime@getRuntime().exec('cmd')` | Static method access |
| MVEL | `Runtime.getRuntime().exec('cmd')` | Import java.lang.* |
| JEXL | `''.class.forName('java.lang.Runtime').getRuntime().exec('cmd')` | Reflection needed |
| Nashorn | `java.lang.Runtime.getRuntime().exec('cmd')` | Full Java access |
| Groovy | `"cmd".execute()` | Groovy's String.execute() |

## Exploitability Assessment

| Factor | High | Medium | Low |
|--------|------|--------|-----|
| Expression source | HTTP param | Cookie/Header | DB config |
| Engine type | Groovy/Nashorn (full Java) | SpEL (limited unless T{}) | JEXL (reflection needed) |
| Sandbox present | No sandbox | Custom blacklist | Whitelist sandbox |
| Auth | No auth | User login | Admin |

## Second-Order Expression Injection

DB-stored templates with `${userInput}` substitution → expression is engine-computed but attack string comes from HTTP → worth flagging as second-order. Example:
```
DB stores: "Hello ${customer.name}"  → engine evaluates this
customer.name from HTTP = "${T(java.lang.Runtime).getRuntime().exec('cmd')}"  → injected
```
