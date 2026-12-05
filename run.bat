@echo off
set PATH=D:/workbuddywork/.tools/moon/bin;%PATH%
moon fmt --check
moon check --deny-warn
moon test
moon run cmd -- demo
pause
