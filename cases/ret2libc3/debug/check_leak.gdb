set pagination off
break *0x08048695
run < /tmp/ret2libc3_payload1.bin
printf "before ret: eip=0x%x esp=0x%x\n", (unsigned int)$eip, (unsigned int)$esp
printf "first stack word = 0x%x\n", *(unsigned int *)$esp
break *0x08048460
continue
printf "at puts@plt: [esp]=0x%x [esp+4]=0x%x\n", *(unsigned int *)$esp, *(unsigned int *)($esp+4)
printf "GOT[__libc_start_main] = 0x%x\n", *(unsigned int *)0x0804a024
info proc mappings
