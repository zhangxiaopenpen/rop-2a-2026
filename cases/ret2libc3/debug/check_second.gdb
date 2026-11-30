set pagination off
break *0x0804868a
ignore 1 1
run < /tmp/ret2libc3_payload1.bin
printf "second main gets: s(eax)=0x%x ebp=0x%x ebp-s=0x%x (%d)\n", (unsigned int)$eax, (unsigned int)$ebp, $ebp-$eax, $ebp-$eax
printf "return address at 0x%x\n", (unsigned int)($ebp+4)
