# ida-re

面向 AI Agent 的本机逆向工程工具与原生 `idalib` / IDAPython 资源索引。

## 为什么会有这个项目？

当前针对 IDA Pro 的主流 AI 接入方案（例如社区 [IDA Pro MCP](https://github.com/mrexodia/ida-pro-mcp) 和 [官方 MCP](https://github.com/HexRaysSA/ida-mcp) 等）普遍倾向于在 IDAPython 之上构建一套庞大、复杂且脆弱的高层抽象接口（例如专用搜索函数、预设格式的代码摘要提取器等）。在真实的 AI 逆向场景中，这种过度封装暴露出明显的结构性缺陷：

1. **抽象脆弱且维护成本高**：逆向分析场景千变万化，预设的高层 API 难以穷尽复杂的分析需求，封装层本身容易引入边界异常与版本兼容 Bug。
2. **割裂预训练知识，徒增 Token 消耗**：主流大模型在预训练阶段已经吸收了海量官方 IDAPython、Hex-Rays SDK 源码及工业界逆向脚本。强行引入一套私有的高层封装，反倒迫使 Agent 把上下文与 Token 浪费在理解、试错陌生抽象上。
3. **数据过早裁剪，扼杀推理链条**：传统封装为了排版整洁，往往会将反编译或分析结果简化为预过滤的字符串或裁剪后的 JSON，丢弃了完整的 AST 语法树、局部变量元数据以及精细的交叉引用结构，致使 Agent 无法发挥编程式逆向的优势。

**ida-re 放弃一切中间封装层**，仅通过 [`SKILL.md`](./SKILL.md) 向 Agent 提供精确的本机环境与工具索引，让 Agent 直接使用原汁原味的 `idalib` 与本机工具自主完成分析：

- **补全工具感知，不做多余教学**：Agent 模型的知识库中本就涵盖各类逆向工具的使用方式，真正缺少的是知晓当前环境中有哪些工具可用。索引只交代工具清单、路径与环境边界，不堆砌冗长的使用教程。
- **兼顾静动态多工具协同**：复杂逆向场景下仅靠纯静态分析往往不够。除了 IDA Pro 9.5（`idalib` / IDAPython / `ida-domain`）与 FLIRT 签名外，索引还明确列出了高度实用的 **LLVM 工具链**（如 `llvm-objdump`、`llvm-readobj`、`llvm-nm`、`llvm-pdbutil`、`lldb` 等），以及弥补静态分析局限的动态插桩工具 **Frida**（`frida`）与各类调试、二进制解析工具。

---

## License

[MIT](./LICENSE)
