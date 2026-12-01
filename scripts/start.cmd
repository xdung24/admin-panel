@echo off
setlocal

for %%I in ("%~dp0..") do set "ROOT_DIR=%%~fI"
set "DATA_DIR=%~dp0data"
set "BACKUP_DIR=%~dp0backup"
set "CERT_DIR=%DATA_DIR%\cert"

if not exist "%DATA_DIR%" mkdir "%DATA_DIR%" || exit /b 1
if not exist "%BACKUP_DIR%" mkdir "%BACKUP_DIR%" || exit /b 1
if not exist "%CERT_DIR%" mkdir "%CERT_DIR%" || exit /b 1

set "VAULT_SERVER_DB=%DATA_DIR%\vault.db"
set "VAULT_SERVER_SECRETS_DB=%DATA_DIR%\vault-secrets.db"
set "TLS_CERT=%CERT_DIR%\localhost.pem"
set "TLS_KEY=%CERT_DIR%\localhost-key.pem"
set "LEGACY_TLS_CERT=%DATA_DIR%\localhost.pem"
set "LEGACY_TLS_KEY=%DATA_DIR%\localhost-key.pem"

if exist "%LEGACY_TLS_CERT%" goto migrate_legacy
if exist "%LEGACY_TLS_KEY%" goto migrate_legacy
goto certificate_check

:migrate_legacy
if exist "%TLS_CERT%" (
  echo Both legacy and protected TLS certificate files exist; resolve the conflict first. 1>&2
  exit /b 1
)
if exist "%TLS_KEY%" (
  echo Both legacy and protected TLS certificate files exist; resolve the conflict first. 1>&2
  exit /b 1
)
if not exist "%LEGACY_TLS_CERT%" (
  echo Legacy TLS certificate pair is incomplete. 1>&2
  exit /b 1
)
if not exist "%LEGACY_TLS_KEY%" (
  echo Legacy TLS certificate pair is incomplete. 1>&2
  exit /b 1
)
move /y "%LEGACY_TLS_CERT%" "%TLS_CERT%" >nul || exit /b 1
move /y "%LEGACY_TLS_KEY%" "%TLS_KEY%" >nul || exit /b 1

:certificate_check
if not exist "%TLS_CERT%" goto generate_certificate
if not exist "%TLS_KEY%" goto generate_certificate
goto certificate_ready

:generate_certificate
if exist "%TLS_CERT%" (
  echo TLS certificate pair is incomplete. 1>&2
  exit /b 1
)
if exist "%TLS_KEY%" (
  echo TLS certificate pair is incomplete. 1>&2
  exit /b 1
)
if not exist "%ROOT_DIR%\bin\mkcert.exe" (
  echo Bundled mkcert helper is not built; run scripts\build.cmd first. 1>&2
  exit /b 1
)
"%ROOT_DIR%\bin\mkcert.exe" -cert-file "%TLS_CERT%" -key-file "%TLS_KEY%" localhost 127.0.0.1 ::1 || exit /b 1

:certificate_ready
if not exist "%TLS_CERT%" (
  echo TLS certificate pair is incomplete. 1>&2
  exit /b 1
)
if not exist "%TLS_KEY%" (
  echo TLS certificate pair is incomplete. 1>&2
  exit /b 1
)
icacls "%CERT_DIR%" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" >nul
if errorlevel 1 echo WARNING: could not restrict TLS certificate directory permissions. 1>&2
icacls "%TLS_CERT%" /inheritance:r /grant:r "%USERNAME%:F" >nul
if errorlevel 1 echo WARNING: could not restrict TLS certificate permissions. 1>&2
icacls "%TLS_KEY%" /inheritance:r /grant:r "%USERNAME%:F" >nul
if errorlevel 1 echo WARNING: could not restrict TLS private key permissions. 1>&2

if not defined VAULT_SERVER_DB_PASSWORD set "VAULT_SERVER_DB_PASSWORD=local-development-password"

echo Using admin server DB at %VAULT_SERVER_DB%
echo Using admin server secrets DB at %VAULT_SERVER_SECRETS_DB%
echo Using admin server backups at %BACKUP_DIR%
echo Using TLS certificate at %TLS_CERT%

"%ROOT_DIR%\bin\admin-panel.exe" --db "%VAULT_SERVER_DB%" --secrets-db "%VAULT_SERVER_SECRETS_DB%" --backup-dir "%BACKUP_DIR%" --http-addr "127.0.0.1:8201" --https-addr "127.0.0.1:8200" --tls-cert "%TLS_CERT%" --tls-key "%TLS_KEY%"
set "EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %EXIT_CODE%
