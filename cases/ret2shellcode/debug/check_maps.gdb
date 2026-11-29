set pagination off
set exec-wrapper setarch i386 -X
break *0x080485b4
run < /tmp/ret2sc_in.txt
printf "maps under setarch i386 -X:\n"
info proc mappings
