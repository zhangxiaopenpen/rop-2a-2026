set pagination off
break *0x08048ea1
run < /tmp/ret2sys_payload.bin
printf "before ret: eip=0x%x esp=0x%x\n", (unsigned int)$eip, (unsigned int)$esp
printf "first gadget on stack = 0x%x\n", *(unsigned int *)$esp
break *0x08049421
continue
printf "at int 0x80: eax=0x%x ebx=0x%x ecx=0x%x edx=0x%x\n", $eax, $ebx, $ecx, $edx
printf "ebx points to: "
x/s $ebx
x/2i $eip
