#!/bin/bash
# tools/limit.sh 60 command...   Stops a command that takes longer than this many seconds.
exec perl -e 'alarm shift; exec @ARGV or die "$ARGV[0]: $!\n"' "$@"
