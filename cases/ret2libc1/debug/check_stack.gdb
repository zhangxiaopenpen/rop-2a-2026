set pagination off
break *0x0804867e
run < /tmp/ret2libc1_in.txt
printf "s(eax) = 0x%x\n", (unsigned int)$eax
printf "ebp    = 0x%x\n", (unsigned int)$ebp
printf "ebp-s  = 0x%x (%d)\n", $ebp-$eax, $ebp-$eax
printf "return address at 0x%x\n", (unsigned int)($ebp+4)
