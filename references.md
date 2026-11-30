# 参考资料与来源

本文件记录实验 2A 的课程资料、公开学习资料和仓库信息。题目附件加入仓库前，应确认来源、分发许可、版本和 SHA-256。

## 课程资料

- 《实验 2 讲解 2026.pdf》：课程提供的实验 2A 说明与课堂案例。
- GitHub 仓库：<https://github.com/zhangxiaopenpen/rop-2a-2026>

## ROP 学习资料

- 基础 ROP：<https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/basic-rop/>
- 中级 ROP：<https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/medium-rop/>
- 高级 ROP：<https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/advanced-rop/advanced-rop/>
- 中级 ret2csu 示例：<https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2__libc_csu_init/hitcon-level5>

## 阶段 1 题目来源

- 题目：CTF Wiki 基础 ROP 示例 `bamboofox-ret2text`，与课件第 17-25 页一致。
- 仓库：<https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2text/bamboofox-ret2text>
- 来源提交：`18d67d158d0729fca20597723c763f475f7968cd`。
- 二进制的 SHA-256 与获取方式见 `cases/ret2text/checksums.txt` 和 `cases/ret2text/analysis.md`；上游未声明再分发许可，二进制不随本仓库提交。

## 阶段 2 题目来源

- 题目：CTF Wiki 基础 ROP 示例 `ret2shellcode-example`，与课件第 26-30 页一致。
- 仓库：<https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2shellcode/ret2shellcode-example>
- 来源提交：`18d67d158d0729fca20597723c763f475f7968cd`。
- 二进制的 SHA-256 与获取方式见 `cases/ret2shellcode/checksums.txt` 和 `cases/ret2shellcode/analysis.md`；上游未声明再分发许可，二进制不随本仓库提交。

## 阶段 3 题目来源

- 题目：CTF Wiki 基础 ROP 示例 `bamboofox-ret2syscall`，与课件第 31-38 页一致。
- 仓库：<https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2syscall/bamboofox-ret2syscall>
- 来源提交：`18d67d158d0729fca20597723c763f475f7968cd`。
- 二进制的 SHA-256 与获取方式见 `cases/ret2syscall/checksums.txt` 和 `cases/ret2syscall/analysis.md`；上游未声明再分发许可，二进制不随本仓库提交。

## 阶段 4 题目来源

- 题目：CTF Wiki 基础 ROP 示例 `ret2libc1`、`ret2libc2`，与课件第 39-56 页一致。
- 仓库：
  - <https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2libc/ret2libc1>
  - <https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2libc/ret2libc2>
- 来源提交：`18d67d158d0729fca20597723c763f475f7968cd`。
- 二进制的 SHA-256 与获取方式见各自目录的 `checksums.txt` 和 `analysis.md`；上游未声明再分发许可，二进制不随本仓库提交。

## 阶段 5 题目来源

- 题目：CTF Wiki 基础 ROP 示例 `ret2libc3`，与课件第 59-72 页一致。
- 仓库：<https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2libc/ret2libc3>
- 来源提交：`18d67d158d0729fca20597723c763f475f7968cd`。
- 附带的 `libc.so` 是 Ubuntu GLIBC 2.23-0ubuntu7；本机实际加载的是
  `/usr/lib/i386-linux-gnu/libc.so.6`（Ubuntu GLIBC 2.35-0ubuntu3.18）。
  两者哈希、偏移与实际 libc 的确定方式见 `cases/ret2libc3/checksums.txt`
  和 `cases/ret2libc3/analysis.md`；二进制与 libc 均不随本仓库提交。

## 阶段 6 题目来源

- 题目：CTF Wiki 中级 ROP 示例 `hitcon-level5`（ret2csu）。
- 仓库：<https://github.com/ctf-wiki/ctf-challenges/tree/master/pwn/linux/user-mode/stackoverflow/ret2__libc_csu_init/hitcon-level5>
- 来源提交：`18d67d158d0729fca20597723c763f475f7968cd`。
- 附带 `libc.so`/`libc.so.6` 为 Ubuntu GLIBC 2.23-0ubuntu9；本机实际加载的是
  `/usr/lib/x86_64-linux-gnu/libc.so.6`（Ubuntu GLIBC 2.35-0ubuntu3.18）。
  哈希、偏移与实际 libc 的确定方式见 `cases/ret2csu/checksums.txt` 和
  `cases/ret2csu/analysis.md`；二进制与 libc 均不随本仓库提交。

## 使用约定

- 参考资料用于理解原理和分析方法，实际地址、偏移、架构和 libc 版本以本地题目为准。
- 未核实来源和许可的题目二进制、共享库和他人脚本不直接提交。
- 报告中说明实际使用的题目版本、环境和参考内容。
