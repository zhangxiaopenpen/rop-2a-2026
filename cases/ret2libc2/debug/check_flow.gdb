set pagination off
break *0x080486c5
run < /tmp/ret2libc2_flow.bin
printf "before ret: eip=0x%x esp=0x%x\n", (unsigned int)$eip, (unsigned int)$esp
x/8wx $esp
break *0x08048460
continue
printf "at gets@plt: [esp]=0x%x [esp+4]=0x%x\n", *(unsigned int *)$esp, *(unsigned int *)($esp+4)
break *0x08048490
continue
printf "at system@plt: [esp]=0x%x [esp+4]=0x%x\n", *(unsigned int *)$esp, *(unsigned int *)($esp+4)
x/s *(char **)($esp+4)
