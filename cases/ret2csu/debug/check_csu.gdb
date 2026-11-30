set pagination off
break *0x400609 if $r12 == 0x601018
run < /tmp/ret2csu_payload1.bin
printf "at call [r12+rbx*8]: rbx=0x%lx rbp=0x%lx\n", $rbx, $rbp
printf "r12=0x%lx r13=0x%lx r14=0x%lx r15=0x%lx\n", $r12, $r13, $r14, $r15
printf "rdi=0x%lx rsi=0x%lx rdx=0x%lx\n", $rdi, $rsi, $rdx
printf "call target value = 0x%lx\n", *(unsigned long *)$r12
