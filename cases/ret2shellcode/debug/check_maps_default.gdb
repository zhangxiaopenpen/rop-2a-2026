set pagination off
break *0x080485b4
run < /tmp/ret2sc_in.txt
printf "default maps (no READ_IMPLIES_EXEC):\n"
info proc mappings
