@echo off
setlocal

for %%I in ("%~dp0..") do set "ROOT_DIR=%%~fI"
cd /d "%ROOT_DIR%" || exit /b 1
if not exist "bin" mkdir "bin" || exit /b 1

set "CGO_ENABLED=1"
set "CGO_CFLAGS=-D_WIN32_WINNT=0x0600 %CGO_CFLAGS%"

go build -tags "fts5 json1 secure_delete" -ldflags="-s -w" -o "bin\mkcert.exe" ".\cmd\mkcert" || exit /b 1
go build -tags "fts5 json1 secure_delete" -ldflags="-s -w" -o "bin\admin-panel.exe" ".\cmd\admin-panel" || exit /b 1

echo Built bin\mkcert.exe and bin\admin-panel.exe
endlocal
