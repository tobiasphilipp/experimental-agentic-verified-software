#!/bin/bash

COUNT=100000

if [[ ! -e inpipe ]]; then
    mkfifo inpipe
fi
if [[ ! -e outpipe ]]; then
    mkfifo outpipe
fi

./bin/main <inpipe >outpipe &
./bin/test $COUNT >inpipe <outpipe 
