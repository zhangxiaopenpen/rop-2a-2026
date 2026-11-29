# 实验环境记录

记录日期：2026-11-29

## 已核实环境

| 项目 | 结果 |
| --- | --- |
| 宿主项目路径 | `/mnt/d/security-labs/rop-2a-2026` |
| Linux 环境 | WSL2 / Ubuntu 22.04.5 LTS |
| 架构 | x86_64 |
| Python | 3.10.12 |
| GCC | 11.4.0 |
| GDB | 12.1 |
| pwntools | 4.15.1 |
| ROPgadget | 7.7 |
| Git | 2.34.1 |
| 32 位编译检查 | 通过，生成 ELF 32-bit LSB PIE 可执行文件 |

## 虚拟环境

项目使用独立环境：

```text
/mnt/d/security-labs/rop-2a-2026/.venv
```

激活方式：

```bash
cd /mnt/d/security-labs/rop-2a-2026
source .venv/bin/activate
```

直接使用虚拟环境解释器也可以：

```bash
/mnt/d/security-labs/rop-2a-2026/.venv/bin/python --version
```

## 已执行的基础验证

- `python -c "from pwn import *; print('pwntools import ok')"`：通过。
- `gdb --version`：显示 GNU gdb 12.1。
- `checksec --help`：可用；当前命令由 pwntools 提供 `pwn checksec` 入口。
- `ROPgadget --version`：显示 7.7。
- `gcc -m32` 编译简单 C 程序：通过。
- 仓库远端：`https://github.com/zhangxiaopenpen/rop-2a-2026.git`。

## 待补充环境信息

- 每道题的实际文件名、SHA-256、架构和来源。
- 每道题实际加载的动态链接器与 libc 版本。
- 中级扩展题最终选择及其附件版本。
- 复现过程中使用的具体命令和结果。

## 范围说明

本环境仅用于课程提供或明确授权的本地题目。不要使用本项目测试外部服务，也不要把宿主系统的全局安全设置修改作为默认实验步骤。
