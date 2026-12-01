@echo off
setlocal

for %%I in ("%~dp0..") do set "ROOT_DIR=%%~fI"
cd /d "%ROOT_DIR%" || exit /b 1

go install -v -ldflags="-s -w" ".\cmd\mkcert" || exit /b 1
go install -v -ldflags="-s -w" ".\cmd\admin-panel" || exit /b 1

endlocal
