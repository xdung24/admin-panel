#!/usr/bin/env bash

set -euo pipefail
umask 077

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
DATA_DIR=$SCRIPT_DIR/data
BACKUP_DIR=$SCRIPT_DIR/backup
CERT_DIR=$DATA_DIR/cert

mkdir -p "$DATA_DIR" "$BACKUP_DIR" "$CERT_DIR"
chmod 700 "$CERT_DIR"

export VAULT_SERVER_DB=$DATA_DIR/vault.db
export VAULT_SERVER_SECRETS_DB=$DATA_DIR/vault-secrets.db
TLS_CERT=$CERT_DIR/localhost.pem
TLS_KEY=$CERT_DIR/localhost-key.pem
LEGACY_TLS_CERT=$DATA_DIR/localhost.pem
LEGACY_TLS_KEY=$DATA_DIR/localhost-key.pem

if [[ -e "$LEGACY_TLS_CERT" || -e "$LEGACY_TLS_KEY" ]]; then
  if [[ -e "$TLS_CERT" || -e "$TLS_KEY" ]]; then
    echo "Both legacy and protected TLS certificate files exist; resolve the conflict first." >&2
    exit 1
  fi
  if [[ ! -f "$LEGACY_TLS_CERT" || ! -f "$LEGACY_TLS_KEY" ]]; then
    echo "Legacy TLS certificate pair is incomplete." >&2
    exit 1
  fi
  mv "$LEGACY_TLS_CERT" "$TLS_CERT"
  mv "$LEGACY_TLS_KEY" "$TLS_KEY"
fi

if [[ ! -e "$TLS_CERT" && ! -e "$TLS_KEY" ]]; then
  MKCERT=$ROOT_DIR/bin/mkcert
  if [[ ! -x "$MKCERT" ]]; then
    echo "Bundled mkcert helper is not built; run bash scripts/build.sh first." >&2
    exit 1
  fi
  "$MKCERT" -cert-file "$TLS_CERT" -key-file "$TLS_KEY" localhost 127.0.0.1 ::1
fi
if [[ ! -f "$TLS_CERT" || ! -f "$TLS_KEY" ]]; then
  echo "TLS certificate pair is incomplete." >&2
  exit 1
fi
chmod 600 "$TLS_CERT" "$TLS_KEY"

export VAULT_SERVER_DB_PASSWORD="${VAULT_SERVER_DB_PASSWORD:-local-development-password}"

echo "Using admin server DB at $VAULT_SERVER_DB"
echo "Using admin server secrets DB at $VAULT_SERVER_SECRETS_DB"
echo "Using admin server backups at $BACKUP_DIR"
echo "Using TLS certificate at $TLS_CERT"

exec "$ROOT_DIR/bin/admin-panel" --db "$VAULT_SERVER_DB" --secrets-db "$VAULT_SERVER_SECRETS_DB" --backup-dir "$BACKUP_DIR" --http-addr "127.0.0.1:9201" --https-addr "127.0.0.1:9200" --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY"
