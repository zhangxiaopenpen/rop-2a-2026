# 实验 2A 复现入口

本文件是源码仓库的技术复现入口，不包含个人实验报告、演示视频或提交材料。
题目二进制因上游未声明再分发许可，不随本仓库提交；使用
`scripts/fetch_targets.sh` 从固定提交下载并校验。

## 环境

- Linux x86_64（本实验使用 WSL2 / Ubuntu 22.04）。
- Python 3.10+、Git、curl。
- 32 位题目需要 `libc6:i386` 与 32 位加载器：

```bash
sudo dpkg --add-architecture i386
sudo apt update
sudo apt install libc6:i386
```

- 64 位 ret2csu 使用系统 x86_64 libc，无需 32 位运行库。

## 快速开始

```bash
git clone https://github.com/zhangxiaopenpen/rop-2a-2026.git
cd rop-2a-2026

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

sh scripts/fetch_targets.sh     # 下载并校验所有题目附件
python scripts/verify_all.py    # 依次运行 7 道题的 --check
```

`fetch_targets.sh` 固定到上游提交
`18d67d158d0729fca20597723c763f475f7968cd`，下载后逐个核对 SHA-256；
不匹配立即退出。`verify_all.py` 还会在运行前再次核对目标文件哈希。

## 各题入口

| 阶段 | 题目 | 运行命令 | 备注 |
| --- | --- | --- | --- |
| 1 | ret2text | `python cases/ret2text/solve.py --check` | 32 位；偏移 0x70，目标 `0x0804863a` |
| 2 | ret2shellcode | `python cases/ret2shellcode/solve.py --check` | 默认 `setarch i386 -X`；`--direct` 观察现代内核 NX 失败 |
| 3 | ret2syscall | `python cases/ret2syscall/solve.py --check` | 静态 32 位；`execve` 系统调用链 |
| 4 | ret2libc1 | `python cases/ret2libc1/solve.py --check` | 使用自带 `system@plt` 与 `"/bin/sh"` |
| 4 | ret2libc2 | `python cases/ret2libc2/solve.py --check` | `gets` 写入 `"/bin/sh"` 后再 `system` |
| 5 | ret2libc3 | `python cases/ret2libc3/solve.py --check` | 泄漏 `write`/`__libc_start_main`；自动读取实际 libc |
| 6 | ret2csu | `python cases/ret2csu/solve.py --check` | 64 位；`execve` 方案 |
| 6 | ret2csu（system） | `python cases/ret2csu/solve.py --check --method system` | 需要额外栈对齐修正 |

## libc 注意事项

- ret2libc3、ret2csu 使用 `process.libs()` 读取进程实际加载的 libc 路径和
  base，并与泄漏地址计算的 base 精确比较。
- 题目附带的 libc（ret2libc3/ret2csu 的 `target/libc.so`）是旧版 glibc 2.23；
  本实验当前环境实际加载的是系统 glibc 2.35，两者偏移不同。
- `--libc` 只应指定与运行进程完全一致的 libc；脚本会比对 SHA-256 和 base，
  不一致直接报错。

## 题目来源与校验

每个 `cases/<题目>/` 目录包含：

- `analysis.md`：题目条件、偏移推导、GDB 证据、失败与限制；
- `solve.py`：题目专用复现脚本；
- `checksums.txt`：上游路径、提交、文件大小、SHA-256；
- `debug/`：可复跑的 GDB 验证脚本（部分题目）；
- `target/`：本地题目附件，已被 `.gitignore` 忽略。

完整来源列表见 `references.md` 和 `env/environment.md`。

## 不提交的内容

个人报告、演示视频、截图、提交压缩包、`.venv`、题目二进制和 core dump
均不进入 Git。仓库只保留分析、脚本、校验和和复现配置。
