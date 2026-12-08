# Reporte de Auditoría de Procesos y CPU - CeluCell
**Fecha y Hora:** 2026-10-12 00:23:23

## 1. Contenedores Docker Activos (Stack Serv-B / Portafolio)
Los contenedores que estan corriendo de fondo consumen ciclos de sondeo constante y memoria RAM:

| Contenedor | CPU % | Uso de Memoria | PIDs | Comando para Detener |
| :--- | :--- | :--- | :--- | :--- |
| **lzoc-servb-librenms-1** | 0.19% | 27.3MiB / 15.5GiB | 148 | `docker stop lzoc-servb-librenms-1` |
| **lzoc-servb-keycloak-1** | 0.15% | 293.1MiB / 15.5GiB | 42 | `docker stop lzoc-servb-keycloak-1` |
| **lzoc-servb-keycloak-postgres-1** | 0.00% | 18.31MiB / 15.5GiB | 8 | `docker stop lzoc-servb-keycloak-postgres-1` |
| **lzoc-servb-librenms-db-1** | 4.91% | 18.54MiB / 15.5GiB | 11 | `docker stop lzoc-servb-librenms-db-1` |
| **lzoc-servb-netbox-worker-1** | 8.69% | 15.54MiB / 15.5GiB | 4 | `docker stop lzoc-servb-netbox-worker-1` |
| **lzoc-servb-netbox-1** | 0.01% | 351MiB / 15.5GiB | 23 | `docker stop lzoc-servb-netbox-1` |
| **lzoc-servb-netbox-postgres-1** | 0.00% | 8.965MiB / 15.5GiB | 9 | `docker stop lzoc-servb-netbox-postgres-1` |
| **lzoc-servb-netbox-redis-cache-1** | 0.00% | 6.312MiB / 15.5GiB | 9 | `docker stop lzoc-servb-netbox-redis-cache-1` |
| **lzoc-servb-netbox-redis-1** | 0.08% | 5.047MiB / 15.5GiB | 10 | `docker stop lzoc-servb-netbox-redis-1` |

> **Comando rápido para bajar TODOS los contenedores:**
> ```bash
> docker stop $(docker ps -q)
> ```

> **Comando para volver a levantarlos cuando los necesites:**
> ```bash
> docker start lzoc-servb-keycloak-1 lzoc-servb-netbox-1 lzoc-servb-librenms-1 ...
> ```

## 2. Procesos Principales que Consumen CPU (Fuera del Sistema Base)

| PID | Proceso / Qué es | CPU % | RAM % | Tiempo CPU | Comando para Bajarlo |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `1374855` | **🟢 localsearch-ext**<br><small>Proceso de usuario o sistema.</small> | 100.0% | 0.1% | 00:00:00 | `kill -15 1374855` |
| `1374852` | **🟢 python3**<br><small>Proceso de usuario o sistema.</small> | 75.0% | 0.0% | 00:00:00 | `kill -15 1374852` |
| `184710` | **⚠️ Antigravity IDE (Entorno de desarrollo actual)**<br><small>El editor y agentes con los que estas trabajando actualmente.</small> | 23.2% | 0.3% | 02:31:30 | `# No recomendado cerrar directamente mientras programas` |
| `184908` | **⚠️ Antigravity IDE (Entorno de desarrollo actual)**<br><small>El editor y agentes con los que estas trabajando actualmente.</small> | 20.8% | 3.4% | 02:16:03 | `# No recomendado cerrar directamente mientras programas` |
| `188985` | **🟢 brave**<br><small>Proceso de usuario o sistema.</small> | 17.7% | 1.5% | 01:55:15 | `kill -15 188985` |
| `1373334` | **🟢 brave**<br><small>Proceso de usuario o sistema.</small> | 12.4% | 2.0% | 00:00:06 | `kill -15 1373334` |
| `1139` | **⚠️ Xorg**<br><small>Proceso de usuario o sistema.</small> | 9.9% | 0.4% | 10:15:41 | `kill -15 1139` |
| `1353273` | **🟢 OpenCode Desktop (IDE IA alternativo)**<br><small>Aplicacion Electron de OpenCode. Mantiene procesos de renderizado GPU y NodeJS.</small> | 4.8% | 1.8% | 00:00:32 | `pkill -f 'ai.opencode.desktop'` |
| `105913` | **🟢 ChatGPT Desktop + Codex Server**<br><small>Aplicacion de escritorio de ChatGPT con su servidor local de herramientas de codigo (codex).</small> | 4.0% | 0.3% | 04:06:07 | `pkill -f '/usr/lib/chatgpt/ChatGPT'` |
| `106283` | **🟢 ChatGPT Desktop + Codex Server**<br><small>Aplicacion de escritorio de ChatGPT con su servidor local de herramientas de codigo (codex).</small> | 3.9% | 3.1% | 04:03:09 | `pkill -f '/usr/lib/chatgpt/ChatGPT'` |
| `4738` | **🟢 pipewire-pulse**<br><small>Proceso de usuario o sistema.</small> | 3.4% | 0.1% | 03:33:49 | `kill -15 4738` |
| `3345420` | **🟢 brave**<br><small>Proceso de usuario o sistema.</small> | 3.2% | 2.0% | 02:33:05 | `kill -15 3345420` |
| `606726` | **🟢 WhatsDesk (Cliente de WhatsApp)**<br><small>Cliente de mensajeria WhatsApp para Linux basado en Electron.</small> | 2.9% | 2.4% | 02:50:15 | `pkill -f whatsdesk` |
| `1353066` | **🟢 OpenCode Desktop (IDE IA alternativo)**<br><small>Aplicacion Electron de OpenCode. Mantiene procesos de renderizado GPU y NodeJS.</small> | 2.7% | 1.2% | 00:00:18 | `pkill -f 'ai.opencode.desktop'` |
| `185854` | **⚠️ Antigravity IDE (Entorno de desarrollo actual)**<br><small>El editor y agentes con los que estas trabajando actualmente.</small> | 2.3% | 1.2% | 00:15:03 | `# No recomendado cerrar directamente mientras programas` |
| `3032440` | **🟢 Chromium Headless / Bot de WhatsApp (WWebJS)**<br><small>Navegador sin ventana que ejecuta el bot de WhatsApp en segundo plano (ManageWSP). Acumula consumo con pestañas activas.</small> | 1.8% | 2.5% | 01:27:53 | `pkill -f 'ManageWSP/.wwebjs_auth'` |
| `187516` | **🟢 Java Runtime / Servidor de Lenguaje o Keycloak**<br><small>Suele ser el servidor de lenguaje Java de VS Code / Antigravity (JDTLS) compilando en segundo plano con hasta 2GB de RAM, o el contenedor de Keycloak.</small> | 1.7% | 0.2% | 00:11:42 | `pkill -f 'org.eclipse.jdt.ls'` |
| `189329` | **🟢 Java Runtime / Servidor de Lenguaje o Keycloak**<br><small>Suele ser el servidor de lenguaje Java de VS Code / Antigravity (JDTLS) compilando en segundo plano con hasta 2GB de RAM, o el contenedor de Keycloak.</small> | 1.7% | 0.2% | 00:11:40 | `pkill -f 'org.eclipse.jdt.ls'` |
| `937454` | **🟢 SimpleScreenRecorder (Grabador de Pantalla)**<br><small>Grabador de video de escritorio en tiempo real. Codifica video en segundo plano.</small> | 1.6% | 0.9% | 00:02:39 | `pkill -15 simplescreenrec` |
| `1352920` | **🟢 OpenCode Desktop (IDE IA alternativo)**<br><small>Aplicacion Electron de OpenCode. Mantiene procesos de renderizado GPU y NodeJS.</small> | 1.6% | 1.4% | 00:00:11 | `pkill -f 'ai.opencode.desktop'` |

## 3. Guía de Acciones Inmediatas para Liberar 100% de CPU

1. **Java Language Server (JDTLS)**: Si no estás editando código Java en este momento:
   ```bash
   pkill -f 'redhat.java'
   ```
2. **Bot de WhatsApp (Chromium Headless)**: Si el bot quedó en bucle consumiendo 40+ minutos de CPU:
   ```bash
   pkill -f 'ManageWSP/.wwebjs_auth'
   ```
3. **Contenedores Docker de laboratorio (Keycloak, Netbox, LibreNMS)**:
   ```bash
   docker stop $(docker ps -q)
   ```
4. **Grabador de pantalla SimpleScreenRecorder** (si terminaste de grabar):
   ```bash
   pkill simplescreenrecorder
   ```