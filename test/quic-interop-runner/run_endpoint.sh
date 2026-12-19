#!/bin/bash
#
# Entrypoint of hopf's quic-interop-runner endpoint image.

set -e

/setup.sh

echo "hopf interop endpoint: ROLE=$ROLE TESTCASE=$TESTCASE"

if [ "$ROLE" = "client" ]; then
    export INTEROP_WAIT_FOR=sim:57832
    echo "REQUESTS=$REQUESTS"
    exec /hopf/quic-interop
else
    exec /hopf/quic-interop
fi
