set pagination off
break *0x400584
run < /tmp/ret2csu_in.txt
printf "buf(rbp-0x80) = 0x%lx\n", $rbp-0x80
printf "rbp           = 0x%lx\n", $rbp
printf "buf-to-ret    = 0x%lx (%d)\n", ($rbp+8)-($rbp-0x80), ($rbp+8)-($rbp-0x80)
printf "return address at 0x%lx\n", $rbp+8
