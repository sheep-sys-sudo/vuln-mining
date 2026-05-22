# Proactive Triggers

Triggers that fire automatically when specific conditions are detected. Do NOT wait for user to ask.

| Trigger Condition | Action |
|------------------|--------|
| **0 sinks** returned by sinks.sc | Trigger EQ-2 Deep Sink Discovery. Do NOT just report "no sinks found." |
| **All flows L3-coerced** (type-coerced params only) | Skip flow analysis. Focus on Phase 4 blind spots instead. |
| **Fastjson 1.x** detected in pom.xml | Elevate deserialization priority. Check `ParserConfig.getGlobalInstance().isAutoTypeSupport()`. |
| **Custom AuthFilter** (not Shiro/Spring Security) | Run EQ-1 Auth Gap Matrix immediately. DIY auth = most authorization bypasses. |
| **MyBatis `${}`** in mapper XML | Flag SQL injection even if CPG data flow returns 0. Check all callers of the mapper method. |
| **`/engine/**` or `/admin/**` with permitAll** | Common oversight. Verify ALL endpoints under this path — nested endpoints often lack auth. |
| **Dual API architecture** (admin-api + wx-api/open-api) | Check EACH API separately. Admin auth does NOT protect public/user-facing API. |
| **Custom `@LoginUser` pattern** with no interceptor | Endpoints WITHOUT `@LoginUser` param are PUBLIC. Scan each controller individually. |
| **File upload with `generateKey()`** | Check if `lastIndexOf('.')` preserves original suffix — enables arbitrary extension upload. |
