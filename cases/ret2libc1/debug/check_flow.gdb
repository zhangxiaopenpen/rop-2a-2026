set pagination off
break *0x08048689
run < /tmp/ret2libc1_flow.bin
printf "before ret: eip=0x%x esp=0x%x\n", (unsigned int)$eip, (unsigned int)$esp
printf "first stack word = 0x%x\n", *(unsigned int *)$esp
break *0x08048460
continue
printf "at system@plt: [esp]=0x%x [esp+4]=0x%x\n", *(unsigned int *)$esp, *(unsigned int *)($esp+4)
x/s *(char **)($esp+4)
