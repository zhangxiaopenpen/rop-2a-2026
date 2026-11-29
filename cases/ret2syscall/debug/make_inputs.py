#!/usr/bin/env python3
"""生成 ret2syscall 的 GDB 验证输入。

输出：
    /tmp/ret2sys_in.txt        普通输入，用于查看栈帧
    /tmp/ret2sys_payload.bin   solve.py 构造的完整 ROP 链
"""

import importlib.util
from pathlib import Path

SOLVE_PATH = Path(__file__).resolve().parent.parent / "solve.py"
spec = importlib.util.spec_from_file_location("ret2syscall_solve", SOLVE_PATH)
solve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(solve)

with open("/tmp/ret2sys_in.txt", "wb") as f:
    f.write(b"hello\n")

payload = solve.build_payload()
with open("/tmp/ret2sys_payload.bin", "wb") as f:
    f.write(payload)

print(f"payload: {len(payload)} bytes")
