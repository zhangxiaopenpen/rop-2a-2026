# ret2shellcode GDB 验证脚本

在 `cases/ret2shellcode` 目录下运行，并先按 `analysis.md` 获取
`target/ret2shellcode`、激活项目虚拟环境。

## 1. 生成输入

```bash
python debug/make_inputs.py
```

生成 `/tmp/ret2sc_in.txt`（普通输入）和 `/tmp/ret2sc_payload.bin`
（44 字节 shellcode + 填充 + `0x0804a080`）。

## 2. 查看偏移

```bash
gdb -q ./target/ret2shellcode -batch -x debug/check_stack.gdb
```

在 `call gets`（`0x08048593`）处断下，输出 `ebp - s = 0x6c`。

## 3. 查看控制流

```bash
gdb -q ./target/ret2shellcode -batch -x debug/check_flow.gdb
```

使用 `set exec-wrapper setarch i386 -X`，在 `main` 的 `ret`
（`0x080485c6`）处断下，检查栈上的返回地址并单步进入 `buf2`。

## 4. 查看运行时映射

```bash
# 默认内核行为：buf2 所在数据段为 rw-p
gdb -q ./target/ret2shellcode -batch -x debug/check_maps_default.gdb

# READ_IMPLIES_EXEC 兼容模式：数据段为 rwxp
gdb -q ./target/ret2shellcode -batch -x debug/check_maps.gdb
```

两者的差异见 `analysis.md` 第 3.1 节。
