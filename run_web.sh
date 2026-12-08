#!/usr/bin/env bash
# ==============================================================================
# Lanzador de la interfaz Web de Auditoría y Control de Procesos / Contenedores
# ==============================================================================

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${1:-8088}"

echo "========================================================"
echo " Iniciando Panel Web de Auditoría (sysaudit web)"
echo " URL: http://127.0.0.1:${PORT}"
echo " Modo: APLICAR CAMBIOS (--apply)"
echo "========================================================"

python3 "$DIR/sysaudit_web.py" --port "$PORT" --apply
