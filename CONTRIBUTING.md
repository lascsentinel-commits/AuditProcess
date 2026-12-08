# 🤝 Guía para Contribuir a `AuditProcess` (Humanos e Inteligencia Artificial)

Este repositorio es **público** y acepta mejoras de desarrolladores y de **agentes de IA** (Antigravity, Claude Code, Cursor, GitHub Copilot, ChatGPT) mediante **Fork + Pull Request**.

## 🔒 Seguridad del flujo PR
- **No modificas `main` directamente:** propone tus cambios desde un **Fork**.
- Solo el Owner puede aprobar y fusionar (`Merge`) tras ejecutarse los escáneres gratuitos (`gitleaks CLI MIT`, `osv-scanner`, `bandit`, `ruff`, `shellcheck`).

## 🤖 Prompt listo para tu IA
```text
Lee README.md y CONTRIBUTING.md de AuditProcess.
Implementa la mejora solicitada sin añadir dependencias de pago ni secretos (.env, tokens, llaves).
Actualiza README.md si agregas o cambias funcionalidades o controles de seguridad.
Deja lista tu rama en el Fork para abrir un Pull Request hacia main.
```
