set pagination off
set exec-wrapper setarch i386 -X
break *0x080485c6
run < /tmp/ret2sc_payload.bin
printf "before ret: eip=0x%x esp=0x%x\n", (unsigned int)$eip, (unsigned int)$esp
printf "return address on stack = 0x%x\n", *(unsigned int *)$esp
si
printf "after ret:  eip=0x%x esp=0x%x\n", (unsigned int)$eip, (unsigned int)$esp
x/48bx 0x804a080
x/3i $eip
