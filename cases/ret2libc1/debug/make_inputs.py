#!/usr/bin/env python3
"""生成 ret2libc1 的 GDB 验证输入。"""

import importlib.util
from pathlib import Path

SOLVE_PATH = Path(__file__).resolve().parent.parent / "solve.py"
spec = importlib.util.spec_from_file_location("ret2libc1_solve", SOLVE_PATH)
solve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(solve)

with open("/tmp/ret2libc1_in.txt", "wb") as f:
    f.write(b"hello\n")

payload = solve.build_payload()
with open("/tmp/ret2libc1_flow.bin", "wb") as f:
    f.write(payload + b"\n")

print(f"payload: {len(payload)} bytes")
