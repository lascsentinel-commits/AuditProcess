# 🖥️ AuditProcess

Herramienta en Python para auditar consumo de CPU, procesos activos y alias del sistema, generando reportes JSON/Markdown (`audit_cpu.py`) con visualización en panel web (`run_web.sh`, `run_dashboard_v2.sh`, `sysaudit/`).

## ⚡ Uso rápido
```bash
python3 audit_cpu.py
bash run_dashboard_v2.sh
```

---

## 🛡️ Capa de Seguridad y Mantenimiento Automatizado

Este repositorio cuenta con auditoría continua en GitHub Actions (`.github/workflows/security-scan.yml`) usando **únicamente herramientas 100% gratuitas / open-source**:

- **Detección de secretos:** `gitleaks` CLI `v8.30.1` (licencia MIT, sin cuotas ni llaves comerciales).
- **Auditoría de dependencias (CVE):** `google/osv-scanner-action` `v2.7.1` (Apache-2.0) contra la base pública OSV.
- **Análisis estático:** `Bandit`, `Ruff` (reglas de seguridad) y `ShellCheck`, además de `.github/dependabot.yml`.

> **📌 Regla obligatoria de mantenimiento:** Cada vez que se agregue una funcionalidad, módulo o mejora de seguridad, se **debe actualizar también este `README.md`** en el mismo cambio o Pull Request.

---

## 🤝 Cómo Contribuir (Humanos e IA)

¡Las mejoras de la comunidad y las propuestas asistidas por **IA** (Claude, Antigravity, Cursor, Copilot, ChatGPT) son bienvenidas mediante **Fork + Pull Request**!

- Lee la guía paso a paso en [`CONTRIBUTING.md`](./CONTRIBUTING.md).
- Nadie modifica la rama principal directamente: envía tu PR desde un Fork y el Owner lo revisará tras pasar los escáneres gratuitos de seguridad.

---

## 📜 Términos de Uso
El uso de este repositorio está sujeto a [`TERMS_OF_USE.md`](./TERMS_OF_USE.md).
