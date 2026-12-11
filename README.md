# desktop-client-hunting

本地客户端漏洞挖掘技能，使用 deepseek 4.1 flash，高中低严重都挖到过。

## 这是什么

一个面向桌面客户端的漏洞挖掘方法论技能（Agent Skill），覆盖：

- **内嵌浏览器框架**：Electron / CEF / CefSharp / WebView2 / Qt WebEngine / NW.js / Tauri / 自研内嵌
- **桌面框架**：WPF / WinForms / WinUI3
- **投递链**：网页、聊天消息、二维码、自定义协议（deep link）→ 客户端

核心判定只有一句话：**只认 可达 source → 已确认 delivery → 客户端 sink**。引擎不是漏洞，边界才是；sink 不是漏洞，投递才是。

## 核心原则

1. **外部可达优先** —— 本地/LAN/MITM/调试端口/物理接触不计入外部漏洞（跨权限边界的提权除外）
2. **sink ≠ source** —— 协议、桥、渲染 RCE 都只是 sink，先回答"谁把输入喂进来"
3. **先证投递，再谈上限** —— 投递未确认就只写"潜在"，不写 RCE/账号接管
4. **代码级确认** —— 逆向/反编译/动态断点落到函数与行号，界面猜测不算
5. **导出 ≠ 可达** —— native API 先证被程序实际调用（xrefs/断点），不对着导出表硬测

另有两条贯穿全文的纪律：

- **按实际加载定攻击面**：用 OpenArk `ps_module_list` 等枚举进程真实加载的模块，不挖安装目录里未加载的 DLL
- **只读目标、最小影响**：无害 PoC（计算器/回环日志/读 hosts），不碰真资损，测完恢复

## 目录

| 文件 | 内容 |
|---|---|
| `SKILL.md` | 主文件：闸门判定、输入面 Go/Stop、投递链证明、影响阶梯、报告口径 |
| `references/client-surfaces.md` | 引擎识别、外部输入面、各引擎危险 API |
| `references/blackbox-surfaces.md` | 黑盒攻击面清单（框架/协议/端口/桥/文件类型/鉴权） |
| `references/case-library.md` | 泛化案例模式库 + 判负案例 |
| `references/dynamic-verification.md` | UA 金丝雀、桥探测、协议投递测试 |
| `references/windows-toolchain.md` | OpenArk/IDA/rabin2/asar/frida/cdb/procdump/Ghidra 工具链 |
| `references/cef-trust-boundaries.md` | CEF 四层信任边界 + Chrome CVE 基线回溯 |
| `references/electron-trust-boundaries.md` | Electron 四层信任边界 + 已核对 CVE |
| `references/memory-safety.md` | 外部输入 → 原生解析器的内存类漏洞方法 |
| `references/deserialization.md` | 反序列化攻击面与 gadget 验证 |
| `references/report-format.md` | 报告格式、CVSS 速查、exp 附件纪律 |

## 使用

作为 Claude Code（或兼容 agent）的 skill 使用：把本目录放进 `skills/`，触发词包括"桌面客户端""客户端漏洞挖掘""自定义协议""JS 桥"等，见 `SKILL.md` frontmatter。

只对**已授权目标**、私有测试环境使用。
