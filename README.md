# Vuln-Mining

一个基于 Code Property Graph (CPG) 的自动化漏洞挖掘工具集，专注于 Java 应用程序的安全分析。

## 项目结构

```
├── knowledge/        # 漏洞知识库（SQL注入、反序列化、JNDI注入等）
├── queries/          # CPG 查询模板（source/sink/dataflow 定义）
├── references/       # 参考文档、评级标准、CVE 规则
├── scripts/          # 辅助脚本（JSON 提取、评分）
└── SKILL.md          # 项目技能说明
```

## 功能特性

- **多类型漏洞覆盖**: SQL注入、命令注入、表达式注入、反序列化、JNDI注入、JDBC攻击、文件操作、认证绕过、组件CVE
- **CPG 查询模板**: 基于 Joern/ShiftLeft 的数据流分析查询
- **幽灵字节检测**: 针对含非预期字符的路径/参数进行安全分析
- **分阶段流水线**: 从项目发现 → 源码分析 → 验证 → 报告 的完整流程
- **严重性评级**: 参考文档驱动的漏洞定级标准
- **WAF 绕过检查清单**: 覆盖常见 WAF 绕过技术
