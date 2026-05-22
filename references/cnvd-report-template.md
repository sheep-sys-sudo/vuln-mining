# CNVD Report Template

Load this reference ONLY during Phase 5 when writing reports. Do NOT load during Phases 1-4.

## Report Naming

`result/<project>/<vuln-name>-<YYYYMMDD>-<severity>.md`

Severity: 严重(critical) / 高危(high) / 中危(medium) / 低危(low)

## Report Structure (8 Sections)

### 1. 漏洞概述

- 项目简介（一句话说明项目功能定位）
- **项目地址:** <Gitee URL>
- **Star 数:** ~XXXX
- **修复状态:** 未修复
- **漏洞级别:** 高危/中危/严重

### 2. 漏洞类型

- CWE 编号 + 中文描述
- 格式：先概括项目功能，后半段说明漏洞存在及危害
- 示例：CWE-917 表达式注入 — XXX管理系统使用Spring Expression Language处理用户输入，由于未过滤表达式内容，远程攻击者可注入恶意表达式导致服务器端代码执行

### 3. 影响组件

- 组件名、版本
- 受影响接口（完整URL路径）
- 受影响文件（精确到行号）

### 4. 漏洞成因

- 分场景的完整数据流追踪（Source → Sink，每步标注文件+行号）
- 关键代码片段（带行号引用）
- 鉴权/过滤绕过分析
- **对比代码**：如项目内其他接口正确做了防护，引用以证明此接口是遗漏而非设计如此

### 5. 复现步骤

- 最小化搭建步骤（clone + mvn/npm + start）
- 每步有具体命令，读者可直接复制执行
- 验证漏洞存在的具体请求

### 6. PoC

- 引用 POC/requests.md 或内联 curl/httpie 请求
- PoC 需可复现，包含完整请求头和请求体

### 7. 漏洞影响

- 从实际危害角度描述，选取危害最大的角度
- RCE → 服务器完全控制
- SQL注入 → 数据库数据泄露/篡改
- 文件上传 → Webshell植入
- 不写"可能导致"之类的模糊表述

### 8. 修复建议

**紧急修复（最小改动）:**
- 具体代码修改建议，可精确到某文件的某方法
- 如果一行的filter/校验就够，就直接给那一行

**根本修复（架构层面）:**
- 全局性改进建议
- 如：统一SQL参数化、全局输入校验Filter、文件上传白名单机制

## Finalize

- Append project name to `./readed.txt`
- Ask user: keep or delete CPG binary?（`result/<project>/joern/cpg.bin` 通常很大）
