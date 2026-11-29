---
id: 1341
title: 内存取证（Volatility）
date: 2026-10-27
tags: [应急响应, 内存取证, 2026]
status: published
author: K4
cover: null
---

> 面向蓝队/取证分析师：内存（RAM）取证能捕获磁盘取证看不到的"活体"证据——运行中的无文件恶意软件、进程注入、内存中的凭据、已删除但仍驻留的进程、未落盘的 C2 通信。本文聚焦 **Volatility 3** 的工作流、核心插件与实战流程。

## 1. 为什么先做内存取证

- 主机一旦**重启，内存中的证据即永久丢失**。因此"先取证内存、后重启"是事件响应的铁律。
- 磁盘取证回答"存了什么"，内存取证回答"当时在跑什么"。
- 典型高价值目标：LSASS 中的明文/NTLM 凭据、注入到 lsass/svchost/explorer 的 shellcode、已删除 exe 的内存镜像、RWX 私有内存区（注入特征）、活跃/近期网络连接。

## 2. 获取内存镜像

| 场景 | 工具 |
| --- | --- |
| Windows 运行主机 | **WinPmem**、FTK Imager Lite、DumpIt（均为授权调查场景使用） |
| Linux | **AVML**（无内核模块、简便）、LiME（内核模块） |
| 虚拟机 | 直接抓取 VM 的 `.vmem`（VirtualBox/VMware），或 `VBoxManage debugvm dumpvmcore`；最快且无代理 |

取证规范：
- **重启前捕获**，并**同时抓取 pagefile.sys**（部分换出页面可被 Volatility 吸收）。
- 立即对镜像做 **SHA-256 哈希**并记录采集工具/时间，保证**证据链（chain of custody）**。

```bash
# Linux 用 AVML 采集（示例）
sudo ./avml /case/$(hostname)-$(date +%Y%m%d).lime
sha256sum /case/*.lime > /case/hashes.txt
```

## 3. Volatility 3 安装与符号表

- Volatility 3 是当前主线版本；**Volatility 2 已弃用、仓库归档**（Volatility Foundation 官方公告）。V3 用 Python 3 重写，核心改进：**取消 `--profile` 参数要求、自动识别操作系统/内核、结构化输出、内置时间线**。
- 依赖：Python **3.8.0+**，从 PyPI 安装：`pip install volatility3`（或 `pip install "volatility3[full]"` 一并装 YARA/Capstone/pycryptodome）。

符号表机制：
- **Windows**：在线时可自动从 Microsoft 符号服务器拉取并缓存内核符号；离线需提前下载官方 symbol pack（`windows.zip`）放入 `symbols/` 目录。
- **Linux/macOS**：需匹配目标内核版本的 symbol table，用 **dwarf2json** 由 `vmlinux`/调试包生成（`.json.xz`），否则只能做原始字符串 carving。

```bash
pip install volatility3
vol -h                       # 查看全局选项与已加载插件
vol -f memory.raw windows.info   # 第一步：确认镜像可被识别（内核基址/架构/构建号/采集时间）
```

> 若 `windows.info` 失败，几乎总是**符号表问题**（离线环境缺符号包，或 Linux 缺对应内核 symbol table）。后续所有插件都依赖于此步成功。

## 4. 核心插件分类（Windows 前缀 `windows.`）

| 类别 | 插件 | 用途 |
| --- | --- | --- |
| 进程枚举 | `windows.pslist` | 内核进程链表（OS 自身所见） |
| 进程枚举 | `windows.psscan` | 扫描原始内存找进程结构，可发现 DKOM 隐藏进程 |
| 进程关系 | `windows.pstree` | 父子关系树，异常派生一眼可见 |
| 隐藏发现 | `windows.psxview` | 多源交叉，找出"某些来源可见、某些不可见"的进程 |
| 命令行 | `windows.cmdline` | 每个进程的命令行（编码 PowerShell、base64 暴露于此） |
| 网络 | `windows.netscan` | 采集时刻的 TCP/UDP 连接与监听（含外联 C2 IP） |
| 注入 | `windows.malfind` | 标记"可执行+可写+无对应文件"的 VAD 区，典型注入特征 |
| 模块 | `windows.dlllist` / `ldrmodules` | 进程加载的 DLL；`ldrmodules` 暴露被隐藏的 DLL |
| 内核 | `windows.modules` / `modscan` | 内核模块，rootkit 常藏身于此 |
| 凭据 | `windows.hashdump` | 内存中本地 SAM 的 NTLM 哈希 |
| 凭据 | `windows.lsadump` | LSA secrets（缓存域凭据、服务账户密码） |
| 凭据 | `windows.cachedump` | 缓存的域登录凭据 |
| 注册表 | `windows.registry.hivelist` / `printkey` | 内存中的注册表 hive；查 `Run`/`RunOnce` 自启项 |
| 文件 | `windows.filescan` / `dumpfiles` | 内存缓存的文件对象；提取可疑进程内存/文件 |
| 时间线 | `timeliner.Timeliner` | 进程创建等时间线，重建攻击叙事 |

> 凭据类插件（hashdump/lsadump/cachedump）依赖 **pycryptodome**；YARA 插件依赖 yara 库。

## 5. 实战分析流程（Triage 五步）

多数 IR 场景用下面 5 个插件即可覆盖约 80% 的初步研判：

```bash
vol -f memory.raw windows.info     # 0) 定向：确认镜像/构建号/采集时间（所有时间戳都相对它）
vol -f memory.raw windows.pslist    # 1) 进程清单
vol -f memory.raw windows.pstree    # 2) 进程树（异常父子关系）
vol -f memory.raw windows.netscan   # 3) 网络连接（外联可疑 IP 直接出价值）
vol -f memory.raw windows.malfind   # 4) 注入扫描（RWX 私有区）
```

深入调查单个可疑进程（以 PID 4312 为例）：

```bash
vol -f memory.raw windows.cmdline --pid 4312      # 命令行/编码脚本
vol -f memory.raw windows.dlllist --pid 4312      # 加载模块
vol -f memory.raw windows.ldrmodules --pid 4312   # 被隐藏的 DLL
vol -f memory.raw windows.handles --pid 4312      # 打开的文件/注册表句柄
vol -f memory.raw windows.dumpfiles --pid 4312 --dump-dir /case/dumps  # 提取进程内存用于静态分析
```

反 rootkit 交叉验证：

```bash
vol -f memory.raw windows.pslist > pslist.txt
vol -f memory.raw windows.psscan > psscan.txt
# psscan 有而 pslist 没有、且无退出时间的进程 = 强可疑（DKOM 隐藏）
```

## 6. 研判思路（把碎片拼成攻击链）

1. **定向**：`windows.info` 记录采集时间，后续所有时间戳都相对它。
2. **初筛**：`pstree` + `netscan` 找异常（如 `winword.exe` 派生 `cmd.exe`、外联陌生 443）。
3. **深挖**：对可疑 PID 看 `cmdline`（编码 PowerShell）、`dlllist`/`handles`（文件活动）。
4. **注入确认**：`malfind` 命中 `lsass/svchost/explorer` 的 RWX 区高度可疑；`.NET` JIT 等会误报，需结合上下文。
5. **凭据**：`lsadump`/`hashdump` 评估被窃凭据范围（注意：内存凭据恢复具有侵入性，需确认授权范围）。
6. **提取与关联**：`dumpfiles` 导出可疑进程内存，配合 YARA 扫描；与磁盘侧 Prefetch/AmCache/注册表自启项交叉验证，写进事件报告。

> 经典案例链路（公开 IR 复盘）：**钓鱼宏文档 → PowerShell 加载器（cmdline 见 EncodedCommand）→ Cobalt Strike → 勒索**。内存取证可在数小时内从 `pstree`/`cmdline`/`netscan`/`malfind` 还原到根因，而磁盘侧往往只看到已删除的痕迹。

## 7. 注意事项

- **合法性与授权**：内存中可能含其他用户明文凭据，取证前确认 engagement scope 明确覆盖；内部调查常对"用户凭据"设豁免边界以防隐私违规。
- **符号表先行**：Windows 离线环境务必提前备好 symbol pack；Linux 必须匹配内核版本的 symbol table，否则只能字符串 carving。
- **证据链**：采集即哈希、记录工具与时间；镜像只读分析，原始文件不改动。
- **版本差异**：不同 Windows 10/11 版本的某些结构偏移可能变化（如内核池 tag、对象 offset），V3 自动符号解析可缓解大部分问题，但自写插件需注意跨版本兼容。

## 参考来源

- Volatility Foundation — Announcing the Official Parity Release of Volatility 3（V2 弃用、V3 特性与去 `--profile`）：https://volatilityfoundation.org/?p=1091734
- Volatility 3 官方仓库（安装、符号表、Quick Start）：https://volatilityfoundation.org/3
- Volatility 3 文档（插件列表、符号表、教程）：http://volatility3.readthedocs.io/
- Windows Forensics — Windows Memory Forensics with Volatility 3: A Guide（采集、info 起步、插件实战）：https://www.windowsforensics.app/blog/windows-memory-forensics-volatility
- RingSafe — Volatility Memory Forensics: A Walkthrough for IR Teams（工作流、高杠杆插件、真实勒索案例）：https://ringsafe.in/volatility-memory-forensics-walkthrough
- Pillol Hacking — Memory Forensics for Malware Analysis: A Beginner's Guide to Volatility 3 on Windows（pstree/cmdline/netscan/malfind 逐步示例）：https://www.pillolhacking.net/memory-forensics-for-malware-analysis-a-beginners-guide-to-volatility-3-on-windows
- venatus.me — Memory Forensics with Volatility: Pulling Secrets Out of a RAM Dump（符号表、插件速查表）：https://venatus.me/blog/memory-forensics-with-volatility
- CybersecurityElite — Memory Forensics with Volatility 3（进程/注入/凭据/rootkit 工作流）：https://cybersecurityelite.com/forensics/memory-forensics-with-volatility-3


> 本文整理自个人知识库笔记，用于防御研究与技术分享。请勿对未授权系统使用。
