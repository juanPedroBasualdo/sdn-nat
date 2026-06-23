#!/bin/bash

echo "Moviendo archivo controller a 'pox/ext/'..."
cd pox/ext || exit
echo "..."
rm protorouter.py || exit
echo "..."
cd .. && cd ..
echo "..."
cp protorouter.py pox/ext/ || exit
echo "..."
echo "DONE"
echo ""
echo "Ejecutando pox..."
./pox/pox.py log.level --DEBUG protorouter
