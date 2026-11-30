#!/usr/bin/env python3
"""依次验证实验 2A 的所有复现脚本。

先按 checksums 核对目标文件 SHA-256，再运行每个 solve.py --check。
目标不存在时提示先运行 scripts/fetch_targets.sh。
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CASES = [
    (
        "ret2text",
        "cases/ret2text/target/ret2text",
        "edf54bc12bb24c98527541034f447569b432e49433f386ec066b9c8b9435e2c5",
        "cases/ret2text/solve.py",
        [],
    ),
    (
        "ret2shellcode",
        "cases/ret2shellcode/target/ret2shellcode",
        "ef0b9645c0c5609d88865f831bf2deeb3ab96348ef48fe369f14c8725b17152d",
        "cases/ret2shellcode/solve.py",
        [],
    ),
    (
        "ret2syscall",
        "cases/ret2syscall/target/rop",
        "d0886c2165237b999c74266dae44eeb1e206c7f4deeb25687b20e95b830d86fe",
        "cases/ret2syscall/solve.py",
        [],
    ),
    (
        "ret2libc1",
        "cases/ret2libc1/target/ret2libc1",
        "c5603c89e49279a685d515b16721a7a219e8c4b99884aa6ae1a7899619389344",
        "cases/ret2libc1/solve.py",
        [],
    ),
    (
        "ret2libc2",
        "cases/ret2libc2/target/ret2libc2",
        "dbad0d8698945060f287b6ffc685c6bb9802a6da04064e22af94771fad08b238",
        "cases/ret2libc2/solve.py",
        [],
    ),
    (
        "ret2libc3",
        "cases/ret2libc3/target/ret2libc3",
        "f3683777aae2eb2851f94abd00ebfb9def8eadaeac93fbafb06cbeb274003814",
        "cases/ret2libc3/solve.py",
        [],
    ),
    (
        "ret2csu (execve)",
        "cases/ret2csu/target/level5",
        "16c4c3a872b2cf50dfead622fee7f2087fe5472882a8179dc67eda7b7c2e7ab6",
        "cases/ret2csu/solve.py",
        [],
    ),
    (
        "ret2csu (system)",
        "cases/ret2csu/target/level5",
        "16c4c3a872b2cf50dfead622fee7f2087fe5472882a8179dc67eda7b7c2e7ab6",
        "cases/ret2csu/solve.py",
        ["--method", "system"],
    ),
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    if not shutil.which("setarch"):
        print("[!] setarch 不在 PATH 中；ret2shellcode 需要它", file=sys.stderr)
        return 1

    failures = 0
    for name, target_rel, expected, solve_rel, extra in CASES:
        target = ROOT / target_rel
        solve = ROOT / solve_rel
        if not target.is_file():
            print(f"[FAIL] {name}: 缺少 {target_rel}；先运行 scripts/fetch_targets.sh")
            failures += 1
            continue
        actual = sha256(target)
        if actual != expected:
            print(f"[FAIL] {name}: SHA-256 不匹配 {target_rel}")
            print(f"       expected {expected}")
            print(f"       actual   {actual}")
            failures += 1
            continue

        cmd = [sys.executable, str(solve), "--check", *extra]
        try:
            proc = subprocess.run(
                cmd,
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            print(f"[FAIL] {name}: 超时")
            failures += 1
            continue

        if proc.returncode == 0:
            print(f"[PASS] {name}")
        else:
            print(f"[FAIL] {name}: exit {proc.returncode}")
            lines = proc.stdout.strip().splitlines()
            for line in lines[-12:]:
                print(f"       {line}")
            failures += 1

    print()
    if failures:
        print(f"[!] {failures} 项失败")
        return 1
    print(f"[+] {len(CASES)} 项全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
