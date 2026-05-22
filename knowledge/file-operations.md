# File Operations — Judgment Manual

Covers: arbitrary file upload (RCE), arbitrary file read, path traversal, arbitrary file write.

## Trigger
`sinks-inventory.json` contains `file-write` category: `FileOutputStream.<init>`, `FileWriter.<init>`, `Files.write()`, `Files.copy()`.
Or SSRF category with `file://` potential.

---

## Part A: File Upload → RCE

### Step 0: Classify the Upload First

Every file upload finding MUST be classified along two axes:

**Axis 1 — Directory Traversal:**
| Type | Condition | Example |
|------|-----------|---------|
| **Cross-dir** | `../` works, can escape upload dir | `fileName = "../../webapps/ROOT/shell.jsp"`, Zip Slip, `getCanonicalPath()` NOT called |
| **Fixed-dir** | File stays in configured upload dir | UUID rename, hardcoded path + `getCanonicalPath()`, `Pattern.compile("[a-zA-Z0-9.]+")` |

**Axis 2 — RCE Capability:**
| Type | Condition | Example |
|------|-----------|---------|
| **Direct RCE** | Target supports JSP/JSPX/PHP parsing OR can bypass existing WAF | JSP in webroot, Fastjson `\x` escape bypass, Ghost Bit output truncation |
| **Indirect RCE** | No executable parsing, BUT cross-dir can chain with other vulns | Write `authorized_keys`, overwrite crontab, write `.class` to classpath, overwrite config→deser |
| **Non-RCE** | Neither cross-dir nor executable parsing | Fixed dir + only image/binary, or `/tmp` outside webroot with no traversal |

### Confirmation Checklist

1. **Extension/Content validation?** — Whitelist or blacklist? `lastIndexOf('.')` → substring for suffix check? Can `.jsp` / `.jspx` / `.war` be uploaded? Magic bytes check or just `getContentType()`? Also check WAF: Fastjson `\x`/`\u` escape? Ghost Bits OutputStream truncation?
2. **Cross-directory or fixed?** — Can `../` traverse out? Is `getCanonicalPath()` called BEFORE concatenation? Zip entry names validated? For zip: `zipEntry.getName()` checked for `..`?
3. **Storage location vs web root?** — Under web root → direct JSP execution? Or `/tmp`/external? Does servlet container parse `.jsp` at the target path? Check `web.xml` `<servlet-mapping>` for JspServlet.
4. **RCE chain available?** — If not direct RCE, can cross-dir write: `~/.ssh/authorized_keys`, crontab, classpath `.class` overwrite, `web.xml` overwrite, Spring config XML, `logback.xml` (auto-reload)?
5. **Ghost Bits applicable?** — Does `OutputStream.write(int)` path allow Unicode chars with low-8-bit matching dangerous ASCII? Attack char: U+962E (阮) → 0x2E = '.' → bypass WAF checking for dots?

### Vulnerable Pattern (Direct RCE, Fixed-dir)
```java
// No extension check + rename=false + web root
String filename = file.getOriginalFilename();  // shell.jsp
uploadFile.setRename(false);                    // keeps original name
// → webroot/resources/signature/shell.jsp → HTTP access = RCE
```

### Vulnerable Pattern (Direct RCE, Cross-dir)
```java
// Zip Slip: no path validation on zip entry names
ZipEntry entry = zipFile.getEntry();
String outPath = destDir + "/" + entry.getName();  // entry.getName() = ../../shell.jsp
new FileOutputStream(outPath);
```

### Vulnerable Pattern (Indirect RCE, Cross-dir)
```java
// Cross-dir to non-webroot: can overwrite SSH key or crontab
String path = uploadDir + "/" + filename;  // filename = ../../.ssh/authorized_keys
if (!new File(path).getCanonicalPath().startsWith(safeDir)) { /* only checks AFTER */ }
```

### getCanonicalPath on Directory, NOT on Filename (False Security)

**Pattern**: `getCanonicalPath()` is called on the directory part, but the filename is concatenated afterward WITHOUT validation. The canonical call protects the prefix but not the trailing filename segments.

```java
// VULNERABLE: canonical path on dir, but fileName appended AFTER
String dir = basePath + "/" + userDir;
dir = new File(dir).getCanonicalPath();              // ← only dir is safe
OutputStream os = new FileOutputStream(dir + "/" + fileName);  // ← fileName can still ../
// Attack: fileName = ../../webapps/ROOT/shell.jsp
```

**Real case — JeeWMS TokenController.saveImage()**:
```java
fileAddr = ResourceUtil.getConfigByName("webUploadpath") + File.separator + fileAddr;
File f = new File(fileAddr);
f.mkdirs();
fileAddr = f.getCanonicalPath();           // ← dir is now safe: C:\upFiles\userDir
OutputStream os = new FileOutputStream(
    fileAddr + File.separator + fileName); // ← fileName NOT validated
    // fileName = ../../../tomcat/webapps/ROOT/shell.jsp → ESCAPES
```

**Detection**: grep for `getCanonicalPath` → check if ANY variable in the subsequent `new FileOutputStream` / `new FileWriter` / `Files.write` is NOT covered by the canonical call. If `dir = getCanonicalPath()` but `path = dir + "/" + userFilename` — vulnerable.

### Raw Servlet File Upload (No Spring MultipartFile)

**Pattern**: File upload using `HttpServletRequest.getInputStream()` + `getParameter()` instead of Spring's `MultipartFile`. Sources.sc catches `getParameter()` and `getInputStream()`, but these don't carry the `multipart-file` category tag, so they're easy to miss during sink-caller tracing.

```java
// No @RequestParam MultipartFile — uses raw Servlet API
String fileName = request.getParameter("imageFileName");   // ← parameter, not multipart
InputStream ins = request.getInputStream();                // ← raw body stream
// ... write ins to file with fileName ...
```

**Detection**: grep for `request.getInputStream()` in controller classes. These bypass `CommonsMultipartResolver` and don't show up in MultipartFile-based source discovery. Must check these separately.

### Safe Pattern
```java
// Whitelist + UUID rename + canonical path check BEFORE write
String ext = FilenameUtils.getExtension(filename);
if (!ALLOWED.contains(ext)) throw ...;
String storedName = UUID.randomUUID() + "." + ext;
Path target = baseDir.resolve(storedName).normalize();
if (!target.startsWith(baseDir)) throw new SecurityException();
```

---

## Part B: Arbitrary File Read / Path Traversal

### Confirmation Checklist

1. **Is the path built from user input?** — `new FileInputStream(baseDir + "/" + userPath)` where `userPath = "../../../etc/passwd"` → arbitrary read.
2. **Is there path normalization?** — `Paths.get(baseDir).resolve(userPath).normalize()` — but if normalize is after concatenation, `../../` still works.
3. **Does validation check prefix?** — `startsWith("/safe/dir/")` without normalize → bypass with `/safe/dir/../../etc/passwd`.
4. **Does it use `getCanonicalPath()`?** — Only canonical path comparison prevents `../../`.

### Vulnerable Pattern
```java
// Direct concatenation, no normalize
String path = downloadDir + "/" + request.getParameter("file");
return new FileInputStream(path);  // ../../../etc/passwd

// startsWith check without normalize
String path = request.getParameter("path");
if (!path.startsWith("/safe/dir/")) throw ...;  // /safe/dir/../../../etc/passwd
return Files.readAllBytes(Paths.get(path));
```

### Safe Pattern
```java
Path base = Paths.get("/safe/dir").toRealPath();
Path resolved = base.resolve(userPath).toRealPath();
if (!resolved.startsWith(base)) throw new SecurityException();
```

### Path Traversal Payload Variants
```
../../../etc/passwd
..%2F..%2F..%2Fetc%2Fpasswd        (URL encoded)
..\\..\\..\\windows\\win.ini        (Windows)
....//....//....//etc/passwd        (nested dots, normalization turns //// into //)
%2e%2e%2f%2e%2e%2f%2e%2e%2fetc/passwd  (double URL encoded)
```

---

## Exploitability Assessment

| Type | High | Medium | Low |
|------|------|--------|-----|
| Upload RCE | No extension check + web root | Blacklist bypass only | Whitelist + non-web-root |
| File read | `../../../` unblocked | Single-level traversal only | Requires auth + basedir |
| File write | Write to webroot/cron/ssh | Write restricted directory | Append-only log file |

## Upload → RCE Payload Table

| Target | Extension | Content |
|--------|-----------|---------|
| Tomcat | `.jsp` | `<% Runtime.getRuntime().exec(cmd) %>` |
| Spring Boot | `.jsp` / `.jspx` | JSP shell (if JSP enabled) |
| Static dir | `.html` with `<script>` | XSS → session hijack |
| Python | `.py` in crontab dir | Reverse shell |
| Linux | write to `~/.ssh/authorized_keys` | SSH key injection |
