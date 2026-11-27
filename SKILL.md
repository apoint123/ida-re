---
name: ida-re
description: 本机逆向工程工具与资源索引：IDA Pro 9.5 (idalib / FLIRT / flair) 及 LLVM (llvm-objdump 等)、MSVC/WinDbg、.NET/Wasm 与 Python 分析工具路径。
---

# 本机逆向工具与资源索引

本机已安装 IDA Pro 9.5，可自行查阅 API 并直接调用原生 `idalib` 与 IDAPython，同时备有以下本机逆向工具与库。

## idalib 与 IDAPython

- **IDA 安装目录**：`C:\Program Files\IDA Professional 9.5\`
- **idalib 目录**：`C:\Program Files\IDA Professional 9.5\idalib\`（包含 `README.txt`、`examples\`、`python\`）
- **IDAPython 模块目录**：`C:\Program Files\IDA Professional 9.5\python\`
- **Python 包**：系统默认 `python`（3.14）已安装并激活 `idapro`（可直接 `import idapro`），并装有 `ida-domain`
- **IDA 配套工具**（位于 IDA 安装目录下）：
  - `idat.exe`
  - `tools\flair\`：`pcf.exe`、`pelf.exe`、`pmacho.exe`、`plb.exe`、`sigmake.exe`、`dumpsig.exe`、`go2pat\`
  - `tools\tilib\tilib.exe`
  - `dbgsrv\`：`win64_remote.exe`、`win32_remote32.exe`、`linux_server*`、`android_*_server`、`mac_server*`

## FLIRT 签名

本机存在三处 FLIRT 签名目录（无 `.til` 配套文件）：

- **IDA 内置签名**：`C:\Program Files\IDA Professional 9.5\sig\`（按架构子目录组织，如 `pc\`、`arm\`）
- **用户签名目录**：`%APPDATA%\Hex-Rays\IDA Pro\sig\`（按架构子目录组织）
- **扩展签名包**：`%APPDATA%\Hex-Rays\IDA Pro\signatures-bundles\`（IDA 默认不自动加载，需按需手动或脚本引入）

FLIRT 匹配仅重命名默认占位名称函数（`sub_*`）并标记 `FUNC_LIB`，不提供完整类型库，函数原型仍依赖调用点传播与推断。

### 扩展签名包结构与选型

`signatures-bundles\` 内每个 `.sig` 均配对同名 `.metadata` 文本文件。可用 `.metadata` 中的 `Variables`（目标/架构/包/版本）与 `Included libraries` 段落核实精确覆盖范围（包内版本可能滞后于最新工具链）：

| 生态      | 路径模式                                                                 | 说明                                                       |
| --------- | ------------------------------------------------------------------------ | ---------------------------------------------------------- |
| **Rust**  | `rust/<triple>/rust_<ver>_<triple>.sig`、`rust/rust_bundle_<triple>.sig` | 优先匹配精确版本；无精确包时可选邻近版本或 `rust_bundle_*` |
| **Go**    | `golang/stdlibs/golang_std_<arch>_<ABI>.sig`                             | 多版本合并包（含 `runtime` 与标准库），按架构与 ABI 区分   |
| **MSVC**  | `windows/vs-channels/<pkg>/Microsoft.<pkg>_<arch>.sig`                   | 涵盖 `CRT-*`、`MFC*`、`ATL`、`Win10SDK`、`Win11SDK`        |
| **Linux** | `linux/<distro>/<distro>-<pkg>-<arch>.sig`                               | 按发行版（`debian` / `ubuntu`）、包名与架构区分            |

- **Rust 工具链版本线索**：二进制内通常残留 `/rustc/<40位 commit>/library/...` 路径字符串，可通过该 commit 对应工具链版本来筛选 `rust_<ver>_<triple>.sig`。

## 本机工具索引

### 已在 `PATH`

- **LLVM 23.1.5**（`C:\Program Files\LLVM\bin\`）：`llvm-objdump`、`llvm-readobj`、`llvm-nm`、`llvm-strings`、`llvm-size`、`llvm-objcopy`、`llvm-cxxfilt`、`llvm-pdbutil`、`llvm-symbolizer`、`lldb`、`lldb-server`、`clang`、`clang++`、`lld-link`、`ld.lld`、`wasm-ld`（未附带 `llvm-readelf`、`llvm-dwarfdump`、`llvm-mc`；`llvm-cxxfilt` 仅支持 GNU/Itanium）
- **语言与生态**：`ilspycmd`、`go`（含 `go version -m`、`go tool objdump`、`go tool nm`）、`rustc`、`cargo`、`dotnet`
- **通用与辅助**：`openssl`、`sqlite3`、`adb`、`mitmdump` / `mitmproxy`、`od`（`PATH` 中 `link.exe` 为 `C:\Program Files\coreutils\bin\link.exe`）

### 不在 `PATH`（需完整路径）

- **MSVC**（`C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.52.37025\bin\Hostx64\x64\`，可用 `C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe` 定位）：`dumpbin.exe`、`undname.exe`、`editbin.exe`
- **Windows Kits 调试器**（`C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\`，另有 `x86\`、`arm64\`）：`cdb.exe`、`ntsd.exe`、`dbh.exe`、`symchk.exe`、`dumpchk.exe`、`gflags.exe`
- **Windows SDK**（`C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\`）：`signtool.exe`
- **MSYS2**（`C:\Program Files\msys64\usr\bin\`）：`readelf.exe`、`objdump.exe`、`nm.exe`、`strings.exe`、`file.exe`、`c++filt.exe`、`addr2line.exe`、`strip.exe`、`hexdump.exe`
- **.NET**：`C:\Users\apoint123\Tools\dnSpy-net-win64\dnSpy.Console.exe`（同目录含 `dnSpy.exe`）
- **WebAssembly**（`C:\Users\apoint123\Tools` 下子目录不在 `PATH`）：
  - `C:\Users\apoint123\Tools\wabt-1.0.41\bin\`：`wasm-objdump`、`wasm2wat`、`wasm-decompile`、`wasm2c`、`wasm-strip`、`wasm-validate`
  - `C:\Users\apoint123\Tools\binaryen-version_130\bin\`：`wasm-dis`、`wasm-as`、`wasm-opt`、`wasm2js`

### Python 分析库（默认 `python` 3.14 环境）

- `pefile`、`dnfile`、`kaitaistruct`、`idapro`、`ida_domain`、`Crypto`（`pycryptodome`）、`Cryptodome`（`pycryptodomex`）、`zstandard`、`frida`
