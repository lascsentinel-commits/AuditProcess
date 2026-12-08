#!/usr/bin/env python3
"""audit_cpu.py - Auditoria inteligente de consumo de CPU y memoria en CeluCell / Linux.

Identifica procesos pesados, contenedores Docker y servicios, explica que hacen
en lenguaje claro y genera comandos seguros para bajarlos o pausarlos.
"""

import os
import sys
import json
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPORT_MD = BASE_DIR / "cpu_audit_report.md"
REPORT_JSON = BASE_DIR / "cpu_audit_report.json"

KNOWN_EXPLANATIONS = {
    "java": {
        "title": "Java Runtime / Servidor de Lenguaje o Keycloak",
        "desc": "Suele ser el servidor de lenguaje Java de VS Code / Antigravity (JDTLS) compilando en segundo plano con hasta 2GB de RAM, o el contenedor de Keycloak.",
        "stop_cmd": "pkill -f 'org.eclipse.jdt.ls'",
        "safe_to_stop": True,
        "impact": "Si estas programando en Java, se reiniciara al editar archivos Java. Si no usas Java, es 100% seguro bajarlo."
    },
    "redhat.java": {
        "title": "Red Hat Java Language Server (JDTLS)",
        "desc": "Extension de Java para el IDE. Indexa proyectos y cachea dependencias. Genera picos de 100% de CPU.",
        "stop_cmd": "pkill -f 'redhat.java'",
        "safe_to_stop": True,
        "impact": "Baja la carga de CPU de inmediato. No afecta el resto del IDE."
    },
    "simplescreenrec": {
        "title": "SimpleScreenRecorder (Grabador de Pantalla)",
        "desc": "Grabador de video de escritorio en tiempo real. Codifica video en segundo plano.",
        "stop_cmd": "pkill -15 simplescreenrec",
        "safe_to_stop": True,
        "impact": "Detiene la grabacion de pantalla actual."
    },
    "ai.opencode.des": {
        "title": "OpenCode Desktop (IDE IA alternativo)",
        "desc": "Aplicacion Electron de OpenCode. Mantiene procesos de renderizado GPU y NodeJS.",
        "stop_cmd": "pkill -f 'ai.opencode.desktop'",
        "safe_to_stop": True,
        "impact": "Cierra OpenCode."
    },
    "chromium": {
        "title": "Chromium Headless / Bot de WhatsApp (WWebJS)",
        "desc": "Navegador sin ventana que ejecuta el bot de WhatsApp en segundo plano (ManageWSP). Acumula consumo con pestañas activas.",
        "stop_cmd": "pkill -f 'ManageWSP/.wwebjs_auth'",
        "safe_to_stop": True,
        "impact": "Detiene la conexion activa del bot de WhatsApp hasta que se reinicie."
    },
    "ChatGPT": {
        "title": "ChatGPT Desktop + Codex Server",
        "desc": "Aplicacion de escritorio de ChatGPT con su servidor local de herramientas de codigo (codex).",
        "stop_cmd": "pkill -f '/usr/lib/chatgpt/ChatGPT'",
        "safe_to_stop": True,
        "impact": "Cierra la app de ChatGPT."
    },
    "codex": {
        "title": "OpenAI Codex MCP Server",
        "desc": "Servidor auxiliar de herramientas y MCP de la app ChatGPT.",
        "stop_cmd": "pkill -f '/usr/lib/chatgpt/resources/codex'",
        "safe_to_stop": True,
        "impact": "Libera memoria y CPU auxiliar de ChatGPT."
    },
    "whatsdesk": {
        "title": "WhatsDesk (Cliente de WhatsApp)",
        "desc": "Cliente de mensajeria WhatsApp para Linux basado en Electron.",
        "stop_cmd": "pkill -f whatsdesk",
        "safe_to_stop": True,
        "impact": "Cierra la ventana de WhatsDesk."
    },
    "soffice.bin": {
        "title": "LibreOffice Writer / Calc",
        "desc": "Suite ofimatica ejecutando documentos de texto o planillas (p.ej. informes del portafolio).",
        "stop_cmd": "pkill -15 soffice.bin",
        "safe_to_stop": True,
        "impact": "Guarda tus cambios antes de cerrarlo."
    },
    "antigravity-ide": {
        "title": "Antigravity IDE (Entorno de desarrollo actual)",
        "desc": "El editor y agentes con los que estas trabajando actualmente.",
        "stop_cmd": "# No recomendado cerrar directamente mientras programas",
        "safe_to_stop": False,
        "impact": "Es tu editor actual."
    },
    "dockerd": {
        "title": "Docker Daemon",
        "desc": "Servicio que corre los contenedores (Keycloak, Netbox, LibreNMS, PostgreSQL, Redis).",
        "stop_cmd": "docker stop $(docker ps -q)",
        "safe_to_stop": True,
        "impact": "Bajar los contenedores libera ~1.5 GB de RAM y ciclos constantes de CPU."
    }
}


def get_docker_containers():
    containers = []
    if not shutil.which("docker"):
        return containers
    try:
        res = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "{{json .}}"],
            capture_output=True, text=True, timeout=10
        )
        if res.returncode == 0:
            for line in res.stdout.strip().splitlines():
                if not line.strip():
                    continue
                try:
                    c = json.loads(line)
                    containers.append({
                        "name": c.get("Name"),
                        "id": c.get("ID"),
                        "cpu": c.get("CPUPerc", "0%"),
                        "mem": c.get("MemUsage", ""),
                        "mem_perc": c.get("MemPerc", "0%"),
                        "pids": c.get("PIDs", "0")
                    })
                except Exception:
                    pass
    except Exception:
        pass
    return containers


def get_top_processes(limit=25):
    cmd = ["ps", "-eo", "pid,user,%cpu,%mem,cputime,comm,args", "--sort=-%cpu"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    processes = []
    lines = res.stdout.strip().splitlines()
    if not lines:
        return processes

    for line in lines[1:limit + 1]:
        parts = line.strip().split(None, 6)
        if len(parts) < 7:
            continue
        pid, user, cpu, mem, cputime, comm, args = parts
        try:
            cpu_f = float(cpu)
            mem_f = float(mem)
        except ValueError:
            continue

        # Find explanation
        info = KNOWN_EXPLANATIONS.get(comm, None)
        if not info:
            for k, val in KNOWN_EXPLANATIONS.items():
                if k in args or k in comm:
                    info = val
                    break

        processes.append({
            "pid": int(pid),
            "user": user,
            "cpu": cpu_f,
            "mem": mem_f,
            "time": cputime,
            "comm": comm,
            "args": args[:120],
            "title": info["title"] if info else comm,
            "desc": info["desc"] if info else "Proceso de usuario o sistema.",
            "stop_cmd": info["stop_cmd"] if info else f"kill -15 {pid}",
            "safe": info["safe_to_stop"] if info else (user == os.environ.get("USER"))
        })
    return processes


def generate_report():
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    procs = get_top_processes(20)
    containers = get_docker_containers()

    report_lines = [
        f"# Reporte de Auditoría de Procesos y CPU - CeluCell",
        f"**Fecha y Hora:** {timestamp}\n",
        "## 1. Contenedores Docker Activos (Stack Serv-B / Portafolio)",
        "Los contenedores que estan corriendo de fondo consumen ciclos de sondeo constante y memoria RAM:\n",
    ]

    if containers:
        report_lines.append("| Contenedor | CPU % | Uso de Memoria | PIDs | Comando para Detener |")
        report_lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for c in containers:
            report_lines.append(f"| **{c['name']}** | {c['cpu']} | {c['mem']} | {c['pids']} | `docker stop {c['name']}` |")
        report_lines.append("\n> **Comando rápido para bajar TODOS los contenedores:**\n> ```bash\n> docker stop $(docker ps -q)\n> ```\n")
        report_lines.append("> **Comando para volver a levantarlos cuando los necesites:**\n> ```bash\n> docker start lzoc-servb-keycloak-1 lzoc-servb-netbox-1 lzoc-servb-librenms-1 ...\n> ```\n")
    else:
        report_lines.append("_No hay contenedores Docker en ejecución en este momento._\n")

    report_lines.append("## 2. Procesos Principales que Consumen CPU (Fuera del Sistema Base)\n")
    report_lines.append("| PID | Proceso / Qué es | CPU % | RAM % | Tiempo CPU | Comando para Bajarlo |")
    report_lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")

    for p in procs:
        safe_icon = "🟢" if p["safe"] else "⚠️"
        report_lines.append(f"| `{p['pid']}` | **{safe_icon} {p['title']}**<br><small>{p['desc']}</small> | {p['cpu']}% | {p['mem']}% | {p['time']} | `{p['stop_cmd']}` |")

    report_lines.append("\n## 3. Guía de Acciones Inmediatas para Liberar 100% de CPU\n")
    report_lines.append("1. **Java Language Server (JDTLS)**: Si no estás editando código Java en este momento:\n   ```bash\n   pkill -f 'redhat.java'\n   ```")
    report_lines.append("2. **Bot de WhatsApp (Chromium Headless)**: Si el bot quedó en bucle consumiendo 40+ minutos de CPU:\n   ```bash\n   pkill -f 'ManageWSP/.wwebjs_auth'\n   ```")
    report_lines.append("3. **Contenedores Docker de laboratorio (Keycloak, Netbox, LibreNMS)**:\n   ```bash\n   docker stop $(docker ps -q)\n   ```")
    report_lines.append("4. **Grabador de pantalla SimpleScreenRecorder** (si terminaste de grabar):\n   ```bash\n   pkill simplescreenrecorder\n   ```")

    md_content = "\n".join(report_lines)
    REPORT_MD.write_text(md_content, encoding="utf-8")

    json_data = {
        "timestamp": timestamp,
        "containers": containers,
        "processes": procs
    }
    REPORT_JSON.write_text(json.dumps(json_data, indent=2, ensure_ascii=False), encoding="utf-8")

    return md_content


def interactive_menu():
    print("=" * 65)
    print(" 🔍 AUDITORÍA DE RECURSOS Y PROCESOS - CELUCELL")
    print("=" * 65)
    print(f"Generando diagnóstico en tiempo real...")
    generate_report()
    print(f"✅ Reporte guardado en: {REPORT_MD}")
    print("\nProcesos más pesados detectados:")
    procs = get_top_processes(10)
    for idx, p in enumerate(procs, 1):
        safe_str = "[SEGURO DE BAJAR]" if p["safe"] else "[SISTEMA / CUIDADO]"
        print(f" {idx}. PID {p['pid']:<7} | CPU {p['cpu']:>4.1f}% | RAM {p['mem']:>4.1f}% | {p['title']} {safe_str}")
        print(f"    └─ Acción: {p['stop_cmd']}")
    print("-" * 65)
    print("Para iniciar el panel web interactivo con botones UP/DOWN y cambio de nombres:")
    print("  ./run_web.sh")
    print("=" * 65)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--json":
        generate_report()
        print(REPORT_JSON.read_text(encoding="utf-8"))
    else:
        interactive_menu()
