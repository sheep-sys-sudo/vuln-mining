# Deserialization — Judgment Manual

## Trigger
`sinks-inventory.json` contains `deserialization` category sinks: `JSON.parseObject`, `ObjectInputStream.readObject`, `Yaml.load`, `readValue`.

## Confirmation Checklist

1. **Which library?** — Fastjson vs Jackson vs ObjectInputStream vs SnakeYAML vs XStream. Each has different exploit conditions.
2. **Is the entry class specified?** — `parseObject(json, User.class)` is safe in Fastjson 2.x. `parseObject(json)` without class = autoType trigger.
3. **What version?** — Check pom.xml. Fastjson 1.x → always flag. Fastjson 2.x with autoType disabled → safe. Jackson with `enableDefaultTyping()` → flag.
4. **Classpath gadget?** — Commons Collections, AspectJWeaver, Spring AOP, JNDI classes. Even without public gadget, internal class confusion can work.
5. **Is the input channel authenticated?** — Admin-only JSON parse = lower risk than public API.

## Code Pattern Recognition

### Vulnerable
```java
// Fastjson 1.x — autoType enabled by default
JSON.parseObject(request.getParameter("json"));  // no class specified

// Jackson polymorphic
ObjectMapper om = new ObjectMapper();
om.enableDefaultTyping();  // dangerous
om.readValue(input, Object.class);

// Raw ObjectInputStream
ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
ois.readObject();

// SnakeYAML < 2.0
new Yaml().load(input);
```

### Safe / False Positive
```java
// Fastjson 2.x with specific class
JSON.parseObject(json, UserDTO.class);  // SAFE (no autoType)

// Jackson without defaultTyping
om.readValue(input, UserDTO.class);  // SAFE

// JSONObject.parseObject — different library, not vulnerable
JSONObject.parseObject(json);  // org.json, not Fastjson
```

## Version Table

| Library | Vulnerable | Safe |
|---------|-----------|------|
| Fastjson | ≤ 1.2.80 | 1.2.83+ or 2.x |
| Jackson | 2.0-2.12 with defaultTyping | 2.13+ or no defaultTyping |
| SnakeYAML | ≤ 1.32 | ≥ 2.0 |
| XStream | ≤ 1.4.17 | ≥ 1.4.18 |
| ObjectInputStream | Always (needs gadget) | ValidatingObjectInputStream |

## Exploitability Assessment

| Factor | High | Medium | Low |
|--------|------|--------|-----|
| Library + version | Fastjson 1.x | Jackson+defaultTyping | None found |
| Entry point | Public API | Authenticated | Admin |
| Gadget on classpath | CC/Spring beans | Unknown | Clean classpath |
| JDK version | < 8u191 | 8u191-17 | > 17 |

## Ghost Bits @type Bypass (Fastjson WAF Evasion)

Fastjson 的 `@type` 是 autoType 触发标识，WAF 通常拦截含 `@type` 的请求。以下两种 escape 方式可以绕过 WAF 的字符串匹配。

### 方法 1: `\x` Hex Escape — 非 Hex 字符归零

Fastjson 解析 `\x` 转义时，查 `digits[]` 数组将字符映射为 0-15：

```java
// Fastjson 内部逻辑简化
int value = digits[char1] * 16 + digits[char2];
```

**关键漏洞**：如果字符不在 `0-9a-fA-F` 范围内，`digits[char]` 返回 0。所以：

```
\x40 = digits['4']*16 + digits['0'] = 4*16 + 0 = 0x40 = '@'
\x4J = digits['4']*16 + digits['J'] = 4*16 + 0 = 0x40 = '@'
\x4_ = digits['4']*16 + digits['_'] = 4*16 + 0 = 0x40 = '@'
```

任意非 hex 字符作第二位数 → 计算值等同 `@`。WAF 看到的 `\x4_` 不是 `@type` → 放行。Fastjson 还原 `@` → 触发 autoType。

```json
{"\x40type":"java.awt.Rectangle"}       // 标准 hex escape
{"\x4Jtype":"java.awt.Rectangle"}       // WAF bypass: 'J' 不是 hex → digits['J']=0
{"\x4_type":"java.awt.Rectangle"}       // '_' 作第二 digit，同样效果
```

### 方法 2: `\u` Unicode Escape — Character.digit() 全局范围

`Character.digit(c, 16)` 在全 Unicode 范围 (0-65535) 有**远超 0-9a-fA-F** 的字符返回合法 hex 值。例如某些全角字符、其他语言脚本也被视为合法 hex digit。

```java
// Character.digit() 在 0-65535 范围内有大量字符返回非 -1
for (int i = 0; i <= 65535; i++) {
    if (Character.digit((char) i, 16) != -1) {
        // 该字符被 Java 认为是合法 hex 字符！
    }
}
```

构造 payload：
1. 把 `@type` JSON 全文 Unicode escape → `@type`
2. 替换其中 hex digit 为 `Character.digit()` 认可的等价字符（如非 ASCII 字符）
3. WAF 看到非法 Unicode → 不匹配 `@type` 规则 → 放行
4. Fastjson 调用 `Character.digit()` → 还原 hex 值 → `@type` → 触发 autoType

### 检测

```bash
# 在 audited code 中搜索 Fastjson parseObject 调用点
grep -rn "JSON.parseObject\|JSON.parse\|JSONObject.parse" --include="*.java" src/
# 检查是否有 \x 或 \u 预处理逻辑（很少项目自己处理，一般都是 Fastjson 内置）
# 重点：parseObject 入参是否来自 HTTP request body → 若 Fastjson 1.x → 直接可打
```

### 与 Ghost Bits write() 的关系

这是 Ghost Bits 的另一个分支 — 不依赖 `baos.write()` 截断，而是利用 **Java 标准库字符分类函数**（`Character.digit()`、Fastjson 自定义 `digits[]`）把非预期字符识别为 hex digit。本质相同：不同层对同一字符的语义理解不一致。
