#!/usr/bin/env python3
"""sysaudit_web.py - Interfaz Web de Auditoria, Control y Gestion de Procesos, Contenedores, Puertos y Servicios.
Permite ver procesos y puertos que consumen CPU/RAM o red, bajarlos/subirlos con un boton,
bloquear/desbloquear puertos en el firewall, inhabilitar o habilitar su auto-arranque al inicio,
y personalizar sus nombres y referencias tecnicas contextuales.
"""
import argparse, contextlib, io, json, os, re, signal, subprocess, threading, time, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.machinery import SourceFileLoader

LOCAL_DIR = os.path.dirname(os.path.abspath(__file__))
SYSAUDIT_PATH = os.environ.get("SYSAUDIT_PATH", os.path.join(LOCAL_DIR, "sysaudit") if os.path.exists(os.path.join(LOCAL_DIR, "sysaudit")) else os.path.expanduser("~/.local/bin/sysaudit"))
DATA_DIR = os.path.expanduser("~/.local/share/sysaudit")
BLOCKED_PORTS_FILE = os.path.join(DATA_DIR, "blocked_ports.json")

# Componentes vitales que NUNCA se deben detener o matar sin confirmacion expresa (peligro para el SO)
CRITICAL = re.compile(
    r"^(sshd?|ssh|systemd.*|dbus.*|NetworkManager.*|wpa_supplicant|docker|containerd|dockerd|"
    r"gdm.*|sddm.*|lightdm.*|display-manager.*|polkit.*|udev.*|login.*|getty.*|"
    r"networking|init|Xorg|Xwayland|gnome-shell.*|kwin.*|pipewire.*|wireplumber.*|"
    r"pulseaudio.*|rtkit-daemon.*|upower.*|udisks2.*|accounts-daemon.*|avahi-daemon.*|"
    r"apparmor.*|firewalld.*|ufw.*|irqbalance.*|thermald.*|auditd.*|kernel.*|"
    r"kworker.*|kthreadd.*|rcu_.*|ksoftirqd.*|migration.*|pool_workqueue.*|kauditd.*|"
    r"systemd-timesyncd.*|systemd-resolved.*|systemd-journald.*|systemd-logind.*|systemd-udevd.*|"
    r"initrd.*|zfs-mount.*|dm-event.*|iscsi.*|lvm2.*|multipath.*|rescue.*|emergency.*)(\.service|\.timer)?$",
    re.I
)

# Servicios y utilidades estándar de la distribución Linux / Sistema operativo
SYSTEM_DISTRO = re.compile(
    r"^(cron.*|anacron.*|bluetooth.*|blueman.*|cups.*|cups-browsed.*|colord.*|modemmanager.*|"
    r"packagekit.*|smartd.*|smartmontools.*|rsyslog.*|syslog.*|fstrim.*|apt-daily.*|"
    r"apt-daily-upgrade.*|dpkg-db-backup.*|logrotate.*|man-db.*|systemd-tmpfiles.*|"
    r"e2scrub.*|motd-news.*|plocate-updatedb.*|sysstat.*|alsa-.*|atd.*|audit-rules.*|"
    r"auto-cpufreq.*|chkrootkit.*|connman.*|console-.*|dracut-.*|emergency.*|exim4-.*|"
    r"fail2ban.*|fwupd.*|gssproxy.*|haveged.*|ifupdown.*|iio-sensor-proxy.*|ip6tables.*|"
    r"ipset.*|iptables.*|kbd.*|keyboard-setup.*|kmod-.*|ldconfig.*|libvirt.*|"
    r"lynis.*|mkinitcpio.*|modprobe.*|nfs-.*|nftables.*|nslcd.*|nut-.*|pcscd.*|"
    r"phpsessionclean.*|power-profiles-daemon.*|rc-local.*|rpc-.*|saned.*|secureboot.*|"
    r"speech-dispatcher.*|system76-power.*|tlp.*|tuned.*|unattended-upgrades.*|"
    r"user-runtime-dir.*|user@.*|virt.*|whoopsie.*|xen.*|plymouth.*|snapd.*|"
    r"regenerate-ssh.*|auth-rpcgss.*)(\.service|\.timer)?$",
    re.I
)


def classify_item(t, name, desc="", cmd=""):
    """Determina si un componente es del sistema operativo y si es crítico (no tocar).
    Retorna (is_system: bool, is_critical: bool).
    """
    clean_name = name.split()[0] if name else ""
    base = re.sub(r"\.(service|timer)$", "", clean_name, flags=re.I)

    # 1. Contenedores Docker: son aplicaciones o servicios de usuario
    if t == "container":
        return False, False

    # 2. Timers: mantenimiento de systemd/apt/cron
    if t == "timer":
        crit = bool(CRITICAL.match(clean_name) or CRITICAL.match(base))
        return True, crit

    # 3. Procesos
    if t == "process":
        if base.startswith(("kworker", "rcu_", "ksoftirqd", "migration", "pool_workqueue")) or base in ("kthreadd", "kauditd", "cpuhp"):
            return True, True
        if CRITICAL.match(clean_name) or CRITICAL.match(base):
            return True, True
        if SYSTEM_DISTRO.match(clean_name) or SYSTEM_DISTRO.match(base):
            return True, False
        cmd_str = str(cmd or desc or "").lower()
        if "/lib/systemd/" in cmd_str or "/usr/lib/systemd/" in cmd_str or cmd_str.startswith(("/sbin/", "/usr/sbin/")):
            return True, False
        return False, False

    # 4. Puertos
    if t == "port":
        d = str(desc or "").lower()
        n = str(name or "").lower()
        if any(x in d or x in n for x in ("systemd-resolve", "cupsd", "nut", "upsd", "avahi", "rpcbind", "sshd")):
            return True, False
        if "docker" in d or "carpeta:" in d or "/home/" in d or "managewsp" in d or "auditprocess" in d:
            return False, False
        return False, False

    # 5. Servicios Systemd
    if t == "service":
        if CRITICAL.match(clean_name) or CRITICAL.match(base):
            return True, True
        if SYSTEM_DISTRO.match(clean_name) or SYSTEM_DISTRO.match(base):
            return True, False
        return False, False

    return False, False


def load_blocked_ports():
    try:
        if os.path.exists(BLOCKED_PORTS_FILE):
            with open(BLOCKED_PORTS_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
                if isinstance(d, dict):
                    return d
    except Exception:
        pass
    return {}


def save_blocked_ports(data):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(BLOCKED_PORTS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def get_docker_ports():
    mapping = {}
    try:
        p = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Ports}}\t{{.State}}\t{{.Status}}"],
            capture_output=True, text=True, timeout=5
        )
        for line in p.stdout.strip().splitlines():
            if not line:
                continue
            parts = line.split("\t")
            name = parts[0]
            ports_str = parts[1] if len(parts) > 1 else ""
            state = parts[2] if len(parts) > 2 else ""
            status = parts[3] if len(parts) > 3 else ""
            for match in re.finditer(r"(?:0\.0\.0\.0|\[::\]|127\.0\.0\.1):(\d+)->([^\s,]+)", ports_str):
                port = match.group(1)
                mapping[port] = {
                    "container": name,
                    "state": state,
                    "status": status,
                    "internal": match.group(2),
                    "ports_raw": ports_str
                }
    except Exception:
        pass
    return mapping


def get_proc_info(pid):
    if not pid:
        return {}
    try:
        pid = int(pid)
    except Exception:
        return {}
    info = {"pid": pid}
    try:
        cwd = os.readlink(f"/proc/{pid}/cwd")
        info["cwd"] = cwd
        info["folder"] = os.path.basename(cwd) if cwd else ""
    except Exception:
        pass
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read().replace(b"\x00", b" ").decode(errors="replace").strip()
            info["cmd"] = raw
    except Exception:
        pass
    return info


def block_port(proto, port_num, raw_name=""):
    proto = proto.lower() if proto else "tcp"
    port_str = str(port_num).strip()
    blocked = load_blocked_ports()
    blocked[port_str] = {
        "proto": proto,
        "blocked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "name": raw_name
    }
    save_blocked_ports(blocked)

    p = subprocess.run(
        ["sudo", "-n", "iptables", "-I", "INPUT", "-p", proto, "--dport", port_str, "-j", "DROP"],
        capture_output=True, text=True
    )
    if p.returncode == 0:
        msg = f"Puerto {port_str}/{proto} BLOQUEADO exitosamente con regla iptables DROP."
    else:
        msg = f"Puerto {port_str}/{proto} registrado como BLOQUEADO en sysaudit.\n(Para aplicar regla kernel iptables sin contraseña de sudo, ejecuta:\n  sudo iptables -I INPUT -p {proto} --dport {port_str} -j DROP)"
    safe(sa.hist_event, None, f"[web] BLOCK port {port_str}/{proto}")
    return {"ok": True, "msg": msg}


def unblock_port(proto, port_num):
    proto = proto.lower() if proto else "tcp"
    port_str = str(port_num).strip()
    blocked = load_blocked_ports()
    was_blocked = port_str in blocked
    blocked.pop(port_str, None)
    save_blocked_ports(blocked)

    p = subprocess.run(
        ["sudo", "-n", "iptables", "-D", "INPUT", "-p", proto, "--dport", port_str, "-j", "DROP"],
        capture_output=True, text=True
    )
    msg = f"Puerto {port_str}/{proto} DESBLOQUEADO exitosamente."
    if p.returncode != 0 and was_blocked:
        msg += f"\n(Nota: Si agregaste una regla manual con sudo, retírala con: sudo iptables -D INPUT -p {proto} --dport {port_str} -j DROP)"
    safe(sa.hist_event, None, f"[web] UNBLOCK port {port_str}/{proto}")
    return {"ok": True, "msg": msg}


def close_port(name):
    proto, _, local = name.partition(":")
    port_match = re.search(r":(\d+)$", local)
    port_num = port_match.group(1) if port_match else local

    # 1. Contenedor Docker
    dock_map = get_docker_ports()
    if port_num in dock_map:
        cname = dock_map[port_num]["container"]
        p = subprocess.run(["docker", "stop", cname], capture_output=True, text=True)
        if p.returncode == 0:
            safe(sa.hist_event, None, f"[web] CLOSE port {name} (docker stop {cname})")
            return {"ok": True, "msg": f"Contenedor Docker '{cname}' detenido con éxito.\nPuerto {port_num} cerrado."}
        return {"ok": False, "msg": f"Error al detener contenedor '{cname}':\n{p.stderr or p.stdout}"}

    # 2. Proceso activo
    ports = safe(sa.collect_ports, []) or []
    row = next((p for p in ports if p.get("proto") == proto and (p.get("local") == local or p.get("local", "").endswith(f":{port_num}"))), None)
    if row and row.get("pid"):
        pid = int(row["pid"])
        proc_name = row.get("process") or "proceso"
        try:
            os.kill(pid, signal.SIGTERM)
            time.sleep(0.3)
            try:
                os.kill(pid, 0)
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            safe(sa.hist_event, None, f"[web] CLOSE port {name} (kill {pid} {proc_name})")
            return {"ok": True, "msg": f"Proceso '{proc_name}' (PID {pid}) terminado.\nPuerto {port_num} cerrado."}
        except PermissionError:
            p = subprocess.run(["sudo", "-n", "kill", "-TERM", str(pid)], capture_output=True, text=True)
            if p.returncode == 0:
                return {"ok": True, "msg": f"Proceso (PID {pid}) terminado con sudo.\nPuerto {port_num} cerrado."}
            return {"ok": False, "msg": f"Permiso denegado para terminar PID {pid}. Ejecuta: sudo kill {pid}"}
        except Exception as e:
            return {"ok": False, "msg": f"Error al terminar PID {pid}: {e}"}

    return {"ok": False, "msg": f"No se encontró proceso o contenedor activo en el puerto {local}."}


def open_port(name):
    proto, _, local = name.partition(":")
    port_match = re.search(r":(\d+)$", local)
    port_num = port_match.group(1) if port_match else local

    unblock_port(proto, port_num)

    dock_map = get_docker_ports()
    if port_num in dock_map:
        cname = dock_map[port_num]["container"]
        p = subprocess.run(["docker", "start", cname], capture_output=True, text=True)
        if p.returncode == 0:
            safe(sa.hist_event, None, f"[web] OPEN port {name} (docker start {cname})")
            return {"ok": True, "msg": f"Contenedor Docker '{cname}' iniciado con éxito.\nPuerto {port_num} abierto."}
        return {"ok": False, "msg": f"Error al iniciar contenedor '{cname}':\n{p.stderr or p.stdout}"}

    return {"ok": True, "msg": f"Puerto {port_num} desbloqueado en firewall.\nPuedes iniciar el proceso en su carpeta de origen."}


def disable_port(name):
    proto, _, local = name.partition(":")
    port_match = re.search(r":(\d+)$", local)
    port_num = port_match.group(1) if port_match else local

    dock_map = get_docker_ports()
    if port_num in dock_map:
        cname = dock_map[port_num]["container"]
        subprocess.run(["docker", "update", "--restart=no", cname], capture_output=True, text=True)
        subprocess.run(["docker", "stop", cname], capture_output=True, text=True)
        safe(sa.hist_event, None, f"[web] DISABLE port {name} (docker update --restart=no {cname})")
        return {"ok": True, "msg": f"Contenedor Docker '{cname}' inhabilitado (restart=no) y detenido.\nPuerto {port_num} inhabilitado."}

    close_port(name)
    block_port(proto, port_num, name)
    return {"ok": True, "msg": f"Puerto {port_num} inhabilitado: proceso detenido y puerto bloqueado en firewall."}


def enable_port(name):
    proto, _, local = name.partition(":")
    port_match = re.search(r":(\d+)$", local)
    port_num = port_match.group(1) if port_match else local

    unblock_port(proto, port_num)

    dock_map = get_docker_ports()
    if port_num in dock_map:
        cname = dock_map[port_num]["container"]
        subprocess.run(["docker", "update", "--restart=unless-stopped", cname], capture_output=True, text=True)
        subprocess.run(["docker", "start", cname], capture_output=True, text=True)
        safe(sa.hist_event, None, f"[web] ENABLE port {name} (docker update --restart=unless-stopped {cname})")
        return {"ok": True, "msg": f"Contenedor Docker '{cname}' habilitado al inicio (restart=unless-stopped) e iniciado.\nPuerto {port_num} habilitado y abierto."}

    return {"ok": True, "msg": f"Puerto {port_num} habilitado y desbloqueado en el firewall.\nPuedes iniciar el servicio en su carpeta de origen."}


sa = SourceFileLoader("sysaudit", SYSAUDIT_PATH).load_module()
LOCK = threading.Lock()
TOKEN = __import__("secrets").token_urlsafe(24)
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

ALIASES_PRIMARY = os.path.join(DATA_DIR, "aliases.json")
ALIASES_LOCAL = os.path.join(LOCAL_DIR, "aliases.json")


def load_aliases():
    data = {}
    for p in (ALIASES_PRIMARY, ALIASES_LOCAL):
        try:
            if os.path.exists(p):
                with open(p, "r", encoding="utf-8") as f:
                    d = json.load(f)
                    if isinstance(d, dict):
                        data.update(d)
                break
        except Exception:
            pass
    normalized = {}
    for k, v in data.items():
        if isinstance(v, str):
            normalized[k] = {"alias": v, "ref": ""}
        elif isinstance(v, dict):
            normalized[k] = {
                "alias": str(v.get("alias", "")).strip(),
                "ref": str(v.get("ref", "")).strip(),
            }
    return normalized


def save_aliases(aliases):
    for p in (ALIASES_PRIMARY, ALIASES_LOCAL):
        try:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as f:
                json.dump(aliases, f, indent=2, ensure_ascii=False)
        except Exception:
            pass


def detect_context(t, name, desc=""):
    s = (str(name) + " " + str(desc or "")).lower()
    if "auditprocess" in s:
        return "Auditoría y Gestión de Procesos, Puertos y Servicios (sysaudit web)"
    if "ecosystemservicetech" in s or "celucell" in s:
        return "Plataforma Web CeluCell / Ecosystem Service Tech (Streamlit en puerto 8507)"
    if "managewsp" in s or "wwebjs" in s:
        return "Automatización y Bot de WhatsApp Web (Chromium / Puppeteer en segundo plano)"
    if "whisper" in s:
        return "Motor y API de Transcripción de Voz a Texto por IA (Whisper)"
    if "antigravity" in s:
        return "IDE Antigravity / Servidor de Lenguaje para Desarrollo y Programación"
    if "misemana" in s:
        return "Aplicación Móvil Mi Semana (React Native / Expo)"
    if "keycloak" in s:
        return "Servidor de Identidad, Cuentas y SSO (OAuth2 / Quarkus)"
    if "netbox-worker" in s:
        return "Cola de tareas en segundo plano (RQ Worker) de NetBox"
    if "netbox" in s:
        return "Gestión de Direcciones IP, Racks y Activos de Red (DCIM)"
    if "librenms-db" in s or ("librenms" in s and "db" in s):
        return "Base de datos relacional MariaDB para métricas de LibreNMS"
    if "librenms" in s:
        return "Sistema de Monitoreo de Redes y Tráfico por SNMP"
    if "mariadb" in s or "mysql" in s:
        return "Servidor de Base de Datos relacional MariaDB / MySQL"
    if "postgres" in s or "psql" in s:
        return "Servidor de Base de Datos relacional avanzada PostgreSQL"
    if "redis" in s or "valkey" in s:
        return "Base de datos / Caché en memoria de alta velocidad"
    if "whatsapp" in s or "whatsdesk" in s:
        return "Cliente de WhatsApp Desktop"
    if "redhat.java" in s or "jdtls" in s or "jdt.ls" in s:
        return "Servidor de lenguaje Java (compilación e indexación en IDE)"
    if "opencode" in s:
        return "IDE de desarrollo asistido por Inteligencia Artificial"
    if "chatgpt" in s or "codex" in s:
        return "ChatGPT Desktop con servidor local de herramientas Codex"
    if "simplescreenrecorder" in s or "simplescreenrec" in s:
        return "Grabador de pantalla y audio del escritorio en tiempo real"
    if "brave" in s:
        return "Navegador web Brave (pestañas y extensiones activas)"
    if "chrome" in s or "chromium" in s:
        return "Navegador web Chromium / Chrome"
    if "pipewire" in s or "pulse" in s:
        return "Servidor y enrutador de audio del sistema"
    if "xorg" in s or "xwayland" in s:
        return "Servidor gráfico de ventanas y pantalla"
    if "docker" in s:
        return "Motor principal de contenedores Docker"
    if "containerd" in s:
        return "Runtime de ejecución para contenedores"
    if "cups" in s:
        return "Servicio de impresión y gestión de impresoras"
    if "bluetooth" in s:
        return "Pila de conectividad Bluetooth"
    if "networkmanager" in s:
        return "Gestor de red Wi-Fi, Ethernet y VPN"
    if "ssh" in s or "sshd" in s:
        return "Servidor de acceso seguro remoto por terminal SSH"
    if "streamlit" in s:
        return "Servidor web interactivo CeluCell (Streamlit)"
    if t == "port":
        if "contenedor docker" in s:
            return f"Puerto mapeado a contenedor Docker: {desc}"
        if "carpeta:" in s:
            return f"Puerto de red levantado desde carpeta: {desc}"
        return desc or f"Puerto de red {name} en escucha"
    if t == "timer":
        return f"Temporizador del sistema: {desc or name}"
    return desc or "Proceso o servicio de usuario/sistema"


def safe(fn, default=None, *a, **k):
    try:
        return fn(*a, **k)
    except Exception:
        return default


def split_key(key):
    t, _, n = key.partition(":")
    return t, n


def to_mb(b):
    return None if b is None else round(b / 1048576, 1)


def meminfo():
    d = {}
    try:
        for ln in open("/proc/meminfo"):
            k, v = ln.split(":")
            d[k] = int(v.split()[0]) // 1024
    except Exception:
        return None
    tot, av = d.get("MemTotal", 0), d.get("MemAvailable", 0)
    return {"used_mb": tot - av, "total_mb": tot}


def _gpu_text():
    gs = safe(sa.gpu_info, None) or []
    out = []
    for g in gs:
        if isinstance(g, dict):
            out.append(f"{g.get('name', '')} {g.get('util', '')}".strip())
        else:
            out.append(str(g))
    return ", ".join(out) or None


def get_autostart(t, name, v):
    if t == "container":
        pol = v.get("restart_policy")
        if not pol:
            pol = safe(sa.container_restart_policy, "no", name)
            v["restart_policy"] = pol
        return "enabled" if pol in ("always", "unless-stopped") else "disabled"
    elif t in ("service", "timer"):
        en = v.get("enabled")
        if not en or en == "?":
            en = safe(sa.out, "", ["systemctl", "is-enabled", name])
            if en:
                v["enabled"] = en.strip()
        return "enabled" if en == "enabled" else ("disabled" if en in ("disabled", "masked") else (en or "-"))
    return "-"


def build_state():
    inv = safe(sa.load_inv, {}) or {}
    samples, agg, aggmap = [], [], {}
    r = safe(sa.load_samples, None)
    if r:
        samples = r[1] or []
        for a in safe(sa.aggregate, [], samples) or []:
            agg.append(a)
            aggmap.setdefault(f'{a.get("kind")}:{a.get("name")}', a)
            aggmap.setdefault(a.get("key"), a)
    gm = safe(sa.gpu_live_map, {}) or {}
    gpu_pids = set(safe(sa.gpu_users, {}) or {})
    inv_items = inv.get("items") or {}

    items = []
    for key, v in inv_items.items():
        t = v.get("type") or split_key(key)[0]
        name = v.get("name") or split_key(key)[1]
        a = aggmap.get(key, {})
        gpu = key in gm or name in gm
        is_sys, is_crit = classify_item(t, name, v.get("desc", ""))
        items.append({
            "key": key, "type": t, "name": name, "status": v.get("status", "?"),
            "desc": v.get("desc", ""),
            "cpu_p95": a.get("cpu_p95"),
            "mem_mb": to_mb(a.get("mem_avg")),
            "gpu": gpu,
            "critical": is_crit,
            "is_system": is_sys,
            "autostart": get_autostart(t, name, v),
            "detail": {"inventario": v,
                       "metricas": {k: x for k, x in a.items() if k not in ("key", "kind", "name")}},
        })

    # Procesos sueltos del agregado
    for a in [x for x in agg if x.get("kind") == "process"][:15]:
        key = a.get("key")
        if key and key in inv_items:
            continue
        pid = safe(sa.find_pid, None, a.get("name"))
        det = {"name": a.get("name"), "cpu_p95": a.get("cpu_p95"),
               "ram_avg": a.get("mem_avg")}
        u, args = "", ""
        if pid:
            u, args, _ = safe(sa.proc_meta, ("", "", ""), pid) or ("", "", "")
            det.update({"pid": pid, "user": u, "cmd": args})
        is_sys, is_crit = classify_item("process", a.get("name"), "", args)
        items.append({
            "key": key or f"process:{a.get('name')}", "type": "process",
            "name": a.get("name"), "status": "up", "desc": det.get("cmd", "")[:80],
            "cpu_p95": a.get("cpu_p95"), "mem_mb": to_mb(a.get("mem_avg")),
            "gpu": pid in gpu_pids, "critical": is_crit,
            "is_system": is_sys,
            "autostart": "-",
            "detail": {"inventario": det, "metricas": {}},
        })

    # Puertos en escucha enriquecidos con CWD, carpeta, contenedor Docker y estado de bloqueo
    dock_ports = get_docker_ports()
    blocked_ports = load_blocked_ports()
    for p in safe(sa.collect_ports, []) or []:
        local = p.get("local", "")
        port_match = re.search(r":(\d+)$", local)
        port_num = port_match.group(1) if port_match else local
        proto = p.get("proto", "tcp")
        key = f"port:{proto}:{local}"

        pid = p.get("pid")
        proc_info = get_proc_info(pid)
        dock_info = dock_ports.get(port_num)

        is_blocked = str(port_num) in blocked_ports

        if is_blocked:
            status = "blocked"
        elif p.get("state") == "LISTEN":
            status = "up"
        else:
            status = "inactive"

        autostart = "-"
        if dock_info:
            cname = dock_info["container"]
            pol = safe(sa.container_restart_policy, "no", cname)
            autostart = "enabled" if pol in ("always", "unless-stopped") else "disabled"

        cwd = proc_info.get("cwd", "")
        folder = proc_info.get("folder", "")
        proc_name = p.get("process", "")

        if dock_info:
            is_sys = False
            is_crit = False
        elif cwd and (cwd.startswith("/home/") or "/Documentos/" in cwd or "/Descargas/" in cwd):
            is_sys = False
            is_crit = False
        else:
            is_sys, is_crit = classify_item("port", f"{proto} {local}", proc_name, proc_info.get("cmd", ""))
            if not cwd and not dock_info and not proc_name:
                is_sys = True

        if dock_info:
            desc = f"🐳 Contenedor Docker: {dock_info['container']} (Mapeado a {dock_info.get('internal', '')})"
        elif folder:
            desc = f"📁 Carpeta: {folder} -> {proc_name or 'proceso'} (PID {pid or '-'})"
        elif cwd:
            desc = f"📁 {cwd} -> {proc_name or '-'}"
        else:
            desc = f"-> {proc_name or '-'} (pid {pid or '-'})"

        det = {
            "proto": proto, "local": local, "port_num": port_num,
            "peer": p.get("peer", ""), "process": proc_name, "pid": pid,
            "state": p.get("state", ""), "folder": folder, "cwd": cwd,
            "cmd": proc_info.get("cmd", ""),
            "docker_container": dock_info.get("container") if dock_info else None,
            "blocked": is_blocked,
        }

        items.append({
            "key": key, "type": "port",
            "name": f"{proto} {local}",
            "port_num": port_num,
            "folder": folder,
            "cwd": cwd,
            "docker_container": dock_info.get("container") if dock_info else None,
            "desc": desc,
            "status": status,
            "blocked": is_blocked,
            "cpu_p95": None, "mem_mb": None,
            "gpu": False, "critical": is_crit,
            "is_system": is_sys,
            "autostart": autostart,
            "detail": {"inventario": det, "metricas": {}},
        })

    # Timers dinamicos
    for t in safe(sa.collect_timers, []) or []:
        key = f"timer:{t['unit']}"
        if key in inv_items:
            continue
        det = {"unit": t["unit"], "activates": t.get("activates", ""),
               "enabled": t.get("enabled", ""), "active": t.get("active", "")}
        is_sys, is_crit = classify_item("timer", t["unit"], t.get("activates", ""))
        items.append({
            "key": key, "type": "timer", "name": t["unit"],
            "desc": f"-> {t.get('activates', '')}",
            "status": "up" if t.get("active") in ("active", "waiting") else "down",
            "cpu_p95": None, "mem_mb": None, "gpu": False,
            "critical": is_crit,
            "is_system": is_sys,
            "autostart": "enabled" if t.get("enabled") == "enabled" else "disabled",
            "detail": {"inventario": det, "metricas": {}},
        })

    summ = safe(sa.session_summary, {}, samples) if samples else {}
    load = summ.get("load_avg")
    if load is None:
        load = safe(os.getloadavg, None)
        load = round(load[0], 2) if load else None
    hist = []
    try:
        with open(os.path.join(DATA_DIR, "history.log"), errors="replace") as f:
            hist = [ANSI.sub("", ln.rstrip("\n")) for ln in f.readlines()[-40:]]
    except Exception:
        pass

    aliases = load_aliases()
    for it in items:
        meta = aliases.get(it["key"])
        if isinstance(meta, dict):
            al = meta.get("alias", "")
            rf = meta.get("ref", "")
        elif isinstance(meta, str):
            al = meta
            rf = ""
        else:
            al = ""
            rf = ""
        if not rf:
            rf = detect_context(it["type"], it["name"], it.get("desc", ""))
        it["alias"] = al
        it["ref"] = rf

    return {"apply": bool(sa.APPLY), "ts": time.strftime("%H:%M:%S"),
            "items": items, "load": load, "temp_max": (summ or {}).get("temp_max"),
            "ram": meminfo(), "gpu": _gpu_text(), "history": hist}


ACTIONS = {
    ("service", "down"): "down_service", ("service", "up"): "up_service",
    ("container", "down"): "down_container", ("container", "up"): "up_container",
    ("timer", "down"): "down_timer", ("timer", "up"): "up_timer",
    ("process", "down"): "down_process", ("process", "up"): "up_process",
}


def _ensure_process(inv, key, name):
    if key in inv["items"] and inv["items"][key].get("pid"):
        return None
    pid = safe(sa.find_pid, None, name)
    if not pid:
        return f"No encuentro el PID de '{name}'."
    u, args, _ = safe(sa.proc_meta, ("", "", ""), pid) or ("", "", "")
    inv["items"][key] = {"type": "process", "name": name, "pid": pid,
                         "user": u, "args": args}
    return None


def enable_unit(t, name, inv):
    cmds = []
    if t in ("service", "timer"):
        cmds = [sa.SUDO + ["systemctl", "enable", name]]
        sa.execute(cmds, f"ENABLE {t} {name}")
        k = sa.key_of(t, name)
        if sa.APPLY and k in inv.get("items", {}):
            inv["items"][k]["enabled"] = "enabled"
    elif t == "container":
        cmds = [["docker", "update", "--restart=unless-stopped", name]]
        sa.execute(cmds, f"ENABLE (restart=unless-stopped) contenedor {name}")
        k = sa.key_of("container", name)
        if sa.APPLY and k in inv.get("items", {}):
            inv["items"][k]["restart_policy"] = "unless-stopped"
    else:
        print(f"Habilitar al inicio no aplica a {t}")
    return cmds


def disable_unit(t, name, inv):
    cmds = []
    if t in ("service", "timer"):
        cmds = [sa.SUDO + ["systemctl", "disable", name]]
        sa.execute(cmds, f"DISABLE {t} {name}")
        k = sa.key_of(t, name)
        if sa.APPLY and k in inv.get("items", {}):
            inv["items"][k]["enabled"] = "disabled"
    elif t == "container":
        cmds = [["docker", "update", "--restart=no", name]]
        sa.execute(cmds, f"DISABLE (restart=no) contenedor {name}")
        k = sa.key_of("container", name)
        if sa.APPLY and k in inv.get("items", {}):
            inv["items"][k]["restart_policy"] = "no"
    else:
        print(f"Deshabilitar al inicio no aplica a {t}")
    return cmds


def run_action(key, action, confirm, critical_ok):
    t, name = split_key(key)

    # Manejo especializado de puertos (Cerrar, Abrir, Bloquear, Desbloquear, Inhabilitar, Habilitar, Matar)
    if t == "port":
        if action in ("down", "close"):
            return close_port(name)
        elif action in ("up", "open"):
            return open_port(name)
        elif action == "block":
            proto, _, local = name.partition(":")
            port_match = re.search(r":(\d+)$", local)
            port_num = port_match.group(1) if port_match else local
            return block_port(proto, port_num, name)
        elif action == "unblock":
            proto, _, local = name.partition(":")
            port_match = re.search(r":(\d+)$", local)
            port_num = port_match.group(1) if port_match else local
            return unblock_port(proto, port_num)
        elif action == "disable":
            return disable_port(name)
        elif action == "enable":
            return enable_port(name)
        elif action == "kill":
            return close_port(name)
        else:
            return {"ok": False, "msg": f"Accion '{action}' no disponible para puertos."}

    if action == "kill":
        if t != "process":
            return {"ok": False, "msg": "Matar solo aplica a procesos."}
        fn = getattr(sa, "down_process")
    elif action == "enable":
        fn = lambda n, inv: enable_unit(t, n, inv)
    elif action == "disable":
        fn = lambda n, inv: disable_unit(t, n, inv)
    else:
        fname = ACTIONS.get((t, action))
        if not fname or not hasattr(sa, fname):
            return {"ok": False, "msg": f"Accion '{action}' no disponible para {t}."}
        fn = getattr(sa, fname)

    is_sys, is_crit = classify_item(t, name)
    if is_crit and not critical_ok:
        return {"ok": False, "needs_critical": True,
                "msg": f"'{name}' es una unidad CRÍTICA del sistema operativo (peligro de caída/bloqueo). Requiere confirmación explícita."}

    real = bool(sa.APPLY) or confirm
    with LOCK:
        prev = sa.APPLY
        buf = io.StringIO()
        try:
            sa.APPLY = real
            inv = sa.load_inv()
            if t == "process":
                err = _ensure_process(inv, key, name)
                if err:
                    return {"ok": False, "msg": err}
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                fn(name, inv)
                if real:
                    sa.save_inv(inv)
            out = ANSI.sub("", buf.getvalue()).strip()
            if real:
                safe(sa.hist_event, None, f"[web] {action} {key} APLICADO")
                safe(sa.log, None, f"[web] {action} {key} apply=True")
            else:
                safe(sa.log, None, f"[web] {action} {key} dry-run (vista previa)")
            return {"ok": True, "applied": real, "preview": not real, "msg": out or "(ejecutado con exito)"}
        except Exception as e:
            return {"ok": False, "msg": f"Error: {e}\n{ANSI.sub('', buf.getvalue())}"}
        finally:
            sa.APPLY = prev


def _collect_bg():
    with LOCK:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            safe(sa.quick_check, None)


class H(BaseHTTPRequestHandler):
    server_version = "sysaudit-web"

    def log_message(self, *a):
        pass

    def _host_ok(self):
        h = self.headers.get("Host", "").split(":")[0]
        return h in ("127.0.0.1", "localhost", "0.0.0.0", "100.97.169.86") or h.startswith("192.168.") or h.startswith("100.")

    def _send(self, code, body, ctype="application/json"):
        try:
            b = body if isinstance(body, bytes) else body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, "{}")
        if self.path in ("/", "/index.html"):
            return self._send(200, PAGE.replace("__TOKEN__", TOKEN), "text/html")
        if self.path.startswith("/api/state"):
            return self._send(200, json.dumps(build_state(), default=str))
        self._send(404, "{}")

    def do_POST(self):
        if not self._host_ok() or self.headers.get("X-Token") != TOKEN:
            return self._send(403, '{"ok":false,"msg":"forbidden"}')
        if self.path == "/api/collect":
            threading.Thread(target=_collect_bg, daemon=True).start()
            return self._send(200, '{"ok":true,"msg":"recolectando..."}')
        if self.path == "/api/alias":
            try:
                d = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                k = str(d.get("key", ""))
                al_val = str(d.get("alias", "")).strip()
                ref_val = str(d.get("ref", "")).strip()
                if k:
                    als = load_aliases()
                    if al_val or ref_val:
                        als[k] = {"alias": al_val, "ref": ref_val}
                    else:
                        als.pop(k, None)
                    save_aliases(als)
                    return self._send(200, json.dumps({"ok": True, "alias": al_val, "ref": ref_val}))
                return self._send(400, '{"ok":false,"msg":"Falta key"}')
            except Exception as e:
                return self._send(500, json.dumps({"ok": False, "msg": str(e)}))
        if self.path != "/api/action":
            return self._send(404, "{}")
        try:
            d = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            res = run_action(str(d["key"]), str(d["action"]),
                             bool(d.get("confirm")), bool(d.get("critical_ok")))
        except Exception as e:
            res = {"ok": False, "msg": f"Peticion invalida: {e}"}
        self._send(200, json.dumps(res))


def web(port=8088, apply=True, browser=True):
    sa.APPLY = bool(apply)
    if not (sa.load_inv().get("items")):
        threading.Thread(target=_collect_bg, daemon=True).start()
        time.sleep(0.1)
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer.daemon_threads = True
    srv = ThreadingHTTPServer(("0.0.0.0", port), H)
    url = f"http://localhost:{port}"
    print(f"========================================================")
    print(f" sysaudit web listo en: {url}")
    print(f" Modo: {'APLICAR ORDENES DIRECTAS (--apply)' if apply else 'DRY-RUN (vista previa)'}")
    print(f" Presiona Ctrl+C para detener el servidor")
    print(f"========================================================")
    if browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor cerrado correctamente.")


PAGE = r"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Auditoría y Control de Procesos y Puertos - CeluCell</title>
<style>
:root{
  --bg:#0b0f17;--pn:#131b26;--pnh:#1a2535;--ln:#223044;--tx:#e2e8f0;--mu:#8da2bc;
  --svc:#06b6d4;--ctr:#22c55e;--prc:#eab308;--port:#d946ef;--tmr:#3b82f6;
  --up:#10b981;--dn:#ef4444;--in:#64748b;--auto-on:#0ea5e9;--auto-off:#475569;
}
*{box-sizing:border-box}html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--tx);font:13px/1.45 ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:flex;flex-direction:column}
header{display:flex;flex-wrap:wrap;gap:8px 18px;align-items:center;padding:10px 16px;background:var(--pn);border-bottom:1px solid var(--ln)}
header b{font-size:15px;letter-spacing:0.5px;color:#38bdf8}
.mu{color:var(--mu)}
.badge{padding:2px 10px;border-radius:12px;font-size:11px;font-weight:700}
.dry{background:#422006;color:#fde047;border:1px solid #a16207}.app{background:#064e3b;color:#6ee7b7;border:1px solid #059669}
.cnt{display:flex;gap:10px;flex-wrap:wrap}.cnt span{font-weight:700;font-size:12px}
.bar{display:flex;gap:8px;padding:10px 16px;background:#0d141f;border-bottom:1px solid var(--ln);flex-wrap:wrap;align-items:center}
input,select,button{background:var(--pn);color:var(--tx);border:1px solid var(--ln);border-radius:6px;padding:6px 10px;font:inherit}
input:focus,select:focus{border-color:var(--svc);outline:none}
button{cursor:pointer;font-weight:600;transition:all 0.15s ease}
button:hover{border-color:var(--svc);background:var(--pnh)}
.btn-up{background:#064e3b;color:#a7f3d0;border-color:#059669}.btn-up:hover{background:#047857}
.btn-down{background:#450a0a;color:#fecaca;border-color:#b91c1c}.btn-down:hover{background:#991b1b}
.btn-auto{background:#0c4a6e;color:#bae6fd;border-color:#0284c7}.btn-auto:hover{background:#0369a1}
.btn-disauto{background:#1e293b;color:#94a3b8;border-color:#334155}.btn-disauto:hover{background:#334155}
main{flex:1;overflow:auto;padding:14px 16px;display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:10px;align-content:start}
.card{position:relative;background:var(--pn);border:1px solid var(--ln);border-left:4px solid var(--c);border-radius:8px;padding:10px 12px;display:flex;flex-direction:column;gap:5px;cursor:pointer;transition:transform 0.1s,border-color 0.15s}
.card:hover{border-color:var(--c);background:var(--pnh)}
.r1{display:flex;justify-content:space-between;align-items:center;gap:6px}
.tag{color:var(--c);font-weight:800;font-size:11px;letter-spacing:0.5px}
.pills{display:flex;gap:4px;align-items:center}
.pill{padding:1px 7px;border-radius:10px;font-size:10px;font-weight:700}
.UP{background:#065f46;color:#6ee7b7;border:1px solid #059669}
.DOWN,.FAIL{background:#7f1d1d;color:#fca5a5;border:1px solid #b91c1c}
.INACT{background:#1e293b;color:#94a3b8;border:1px solid #334155}
.BLOQ{background:#581c1c;color:#fca5a5;border:1px solid #ef4444;font-weight:800}
.auto-on{background:#075985;color:#7dd3fc;border:1px solid #0284c7}
.auto-off{background:#1e293b;color:#64748b;border:1px solid #334155}
.pill-crit{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;font-weight:800;letter-spacing:0.3px}
.pill-sys{background:#1e293b;color:#94a3b8;border:1px solid #475569}
.pill-user{background:#064e3b;color:#6ee7b7;border:1px solid #10b981;font-weight:800}
.btn-filter-sys{background:#0c4a6e;color:#7dd3fc;border:1px solid #0284c7;display:flex;align-items:center;gap:6px;font-weight:700;padding:6px 14px;font-size:12px;border-radius:6px;cursor:pointer;transition:all 0.15s ease}
.btn-filter-sys:hover{background:#0284c7;color:#fff}
.btn-filter-sys.hiding{background:#1e293b;color:#94a3b8;border-color:#475569;box-shadow:none}
.card.card-crit{border-right:3px solid #ef4444}
.card.card-crit .tag{color:#f87171}
.card.card-user{border-right:3px solid #10b981;box-shadow:0 0 10px rgba(16,185,129,0.08)}
.warn-critical{background:#450a0a;border:1px solid #b91c1c;color:#fecaca;padding:10px 12px;border-radius:6px;font-size:12px;display:flex;gap:8px;align-items:center;font-weight:700}
.warn-system{background:#1e293b;border:1px solid #475569;color:#cbd5e1;padding:8px 12px;border-radius:6px;font-size:12px}
.warn-user{background:#064e3b22;border:1px solid #059669;color:#6ee7b7;padding:8px 12px;border-radius:6px;font-size:12px;font-weight:600}
.folder-badge{display:inline-flex;align-items:center;gap:4px;background:#092336;color:#38bdf8;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700;border:1px solid #0284c7;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.docker-badge{display:inline-flex;align-items:center;gap:4px;background:#042b1a;color:#4ade80;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700;border:1px solid #16a34a;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dots-btn{background:transparent;border:none;color:var(--mu);font-size:18px;line-height:1;padding:2px 6px;border-radius:4px;cursor:pointer}
.dots-btn:hover{color:#fff;background:#334155}
.nm{font-weight:700;font-size:13px;line-height:1.3;margin-top:2px}
.al-title{color:#fde047;font-weight:700}
.orig-sub{color:var(--mu);font-size:11px;font-weight:normal;margin-left:4px}
.rf{color:#38bdf8;font-size:11.5px;line-height:1.3;background:#091e30;padding:4px 6px;border-radius:4px;border-left:2px solid var(--svc)}
.ds{color:var(--mu);font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.mt{margin-top:auto;display:flex;gap:8px;font-size:11px;padding-top:4px}
.gpu{color:#0b0b0b;background:#a3e635;border-radius:3px;padding:0 4px;font-size:10px;font-weight:700}
.card-btns{display:flex;gap:5px;margin-top:6px;padding-top:6px;border-top:1px solid #1e293b;flex-wrap:wrap}
.card-btns button{flex:1;min-width:70px;font-size:11px;padding:4px 6px;border-radius:4px;text-align:center}
/* Dropdown flotante para los 3 puntos */
.dropdown-menu{position:absolute;right:8px;top:32px;background:#0f172a;border:1px solid #334155;border-radius:6px;box-shadow:0 10px 25px rgba(0,0,0,0.6);z-index:100;min-width:210px;display:flex;flex-direction:column;padding:4px}
.dropdown-menu button{background:transparent;border:none;text-align:left;padding:6px 10px;font-size:12px;color:var(--tx);border-radius:4px;cursor:pointer;display:flex;align-items:center;gap:6px}
.dropdown-menu button:hover{background:#1e293b;color:#fff}
.dropdown-menu hr{border:none;border-top:1px solid #334155;margin:3px 0}
#hist{height:20vh;min-height:90px;overflow:auto;background:#06090e;border-top:1px solid var(--ln);padding:8px 14px;white-space:pre-wrap;color:var(--mu);font-size:11.5px;font-family:monospace}
dialog{background:#0f172a;color:var(--tx);border:1px solid #334155;border-radius:8px;width:min(740px,96vw);max-height:90vh;padding:0;box-shadow:0 20px 40px rgba(0,0,0,0.8)}
dialog::backdrop{background:#000000bb}
.mh{padding:14px 18px;border-bottom:1px solid #1e293b;background:#131c2e}
.mb{padding:14px 18px;overflow:auto;max-height:56vh;display:flex;flex-direction:column;gap:12px}
.edit-box{background:#1e293b;padding:10px 12px;border-radius:6px;display:flex;flex-direction:column;gap:8px;border:1px solid #334155}
.edit-row{display:flex;gap:8px;align-items:center}
.edit-row label{width:110px;font-size:12px;color:var(--mu);font-weight:600}
.edit-row input{flex:1}
.info-card{background:#0d1b2a;border:1px solid #1e3a5f;border-left:4px solid var(--svc);padding:10px 12px;border-radius:6px}
table{border-collapse:collapse;width:100%;font-size:12px}
td{padding:4px 8px 4px 0;vertical-align:top;overflow-wrap:anywhere}
td:first-child{color:var(--mu);width:130px;white-space:nowrap;font-weight:600}
pre{background:#06090e;padding:10px;border-radius:6px;white-space:pre-wrap;margin:8px 0 0;font-size:12px;border:1px solid #1e293b}
.act{display:flex;gap:8px;padding:12px 18px;border-top:1px solid #1e293b;background:#131c2e;flex-wrap:wrap}
.act .sp{flex:1}
.warn{color:var(--prc)}.danger{border-color:var(--dn);color:#fca5a5}
</style></head><body>

<header>
  <b>🛡️ sysaudit control</b>
  <span id="mode" class="badge app">APPLY</span>
  <span id="sum" class="mu"></span>
  <div class="cnt" id="cnt"></div>
  <span class="mu" id="ts" style="margin-left:auto"></span>
  <button id="bRefresh" title="Refrescar vista">🔄 Refrescar</button>
  <button id="bCollect" title="Recolectar métricas del sistema">📊 Recolectar</button>
</header>

<div class="bar">
  <button id="bFilterSys" class="btn-filter-sys" title="Ocultar o mostrar componentes del sistema y críticos">
    🛡️ Sistema: OCULTO (Mostrar)
  </button>
  <input id="q" placeholder="🔍 Buscar por nombre, alias, carpeta, puerto..." aria-label="Filtrar" style="flex:1;min-width:180px">
  <select id="cat" aria-label="Categoria">
    <option value="">Todas las Categorías</option>
    <option value="__user__">📦 Solo Usuario / Apps</option>
    <option value="__system__">🛡️ Solo Sistema (Todos)</option>
    <option value="__critical__">⚠️ Solo Críticos (No Tocar)</option>
    <option value="port">PORT (Puertos en Escucha)</option>
    <option value="container">CTR (Contenedores Docker)</option>
    <option value="process">PRC (Procesos en Ejecución)</option>
    <option value="service">SVC (Servicios Systemd)</option>
    <option value="timer">TMR (Temporizadores)</option>
  </select>
  <select id="st" aria-label="Estado">
    <option value="">Cualquier estado</option>
    <option value="UP">🟢 UP (Activos)</option>
    <option value="BLOQ">🔒 BLOQUEADOS (Firewall)</option>
    <option value="DOWN">🔴 DOWN/FAIL (Detenidos)</option>
    <option value="INACT">⚪ Inactivos</option>
  </select>
  <select id="boot" aria-label="Inicio">
    <option value="">Cualquier inicio</option>
    <option value="enabled">⚡ Inicio: HABILITADO</option>
    <option value="disabled">🚫 Inicio: DESHABILITADO</option>
  </select>
</div>

<main id="grid"></main>
<div id="hist"></div>

<dialog id="dlg">
  <div class="mh" id="mh"></div>
  <div class="mb" id="mb"></div>
  <div class="act">
    <button id="bDown" class="btn-down">⬇️ Bajar (Detener)</button>
    <button id="bUp" class="btn-up">⬆️ Subir (Iniciar)</button>
    <button id="bBlock" class="btn-down" style="background:#450a0a;border-color:#b91c1c">🔒 Bloquear en Firewall</button>
    <button id="bUnblock" class="btn-up" style="background:#064e3b;border-color:#059669">🔓 Desbloquear en Firewall</button>
    <button id="bEnable" class="btn-auto">⚡ Habilitar al Inicio</button>
    <button id="bDisable" class="btn-disauto">🚫 Deshabilitar al Inicio</button>
    <button id="bKill" class="danger">💀 Matar Proceso</button>
    <span class="sp"></span>
    <button id="bClose">Cerrar</button>
  </div>
</dialog>

<script>
const TOKEN = "__TOKEN__";
const CAT = {
  port: ["PORT", "--port"],
  container: ["CTR", "--ctr"],
  service: ["SVC", "--svc"],
  process: ["PRC", "--prc"],
  timer: ["TMR", "--tmr"]
};
const $ = id => document.getElementById(id);
let S = null, cur = null, pending = null, activeMenu = null;

// OCULTAR ELEMENTOS DEL SISTEMA POR DEFECTO
let hideSystem = true;

const st = s => s === "up" ? "UP" : s === "blocked" ? "BLOQ" : s === "failed" ? "FAIL" : s === "down" ? "DOWN" : "INACT";
const fmtMem = m => m == null ? "-" : m >= 1024 ? (m / 1024).toFixed(1) + "G" : Math.round(m) + "M";
const fmtCpu = c => c == null ? "-" : Number(c).toFixed(1) + "%";

function el(t, c, x) {
  const e = document.createElement(t);
  if (c) e.className = c;
  if (x != null) e.textContent = x;
  return e;
}

// Cerrar dropdown si se hace clic fuera
document.addEventListener("click", () => {
  if (activeMenu) { activeMenu.remove(); activeMenu = null; }
});

function updateSysButton() {
  const btn = $("bFilterSys");
  if (!btn) return;
  const sysCount = S && S.items ? S.items.filter(x => x.is_system).length : 0;
  if (hideSystem) {
    btn.textContent = `🛡️ Sistema: OCULTO (${sysCount} ocultos - Mostrar)`;
    btn.classList.add("hiding");
    btn.title = "Haz clic para mostrar todos los componentes del sistema nuevamente";
  } else {
    btn.textContent = "🛡️ Ocultar Sistema (Críticos)";
    btn.classList.remove("hiding");
    btn.title = "Haz clic para ocultar todos los servicios y procesos del sistema";
  }
}

function render() {
  if (!S) return;
  const q = $("q").value.toLowerCase();
  const cat = $("cat").value;
  const sf = $("st").value;
  const bf = $("boot").value;

  $("mode").textContent = S.apply ? "APLICAR (LIVE)" : "DRY-RUN";
  $("mode").className = "badge " + (S.apply ? "app" : "dry");
  const r = S.ram ? fmtMem(S.ram.used_mb) + " / " + fmtMem(S.ram.total_mb) : "-";
  $("sum").textContent = "Carga: " + (S.load ?? "-") + " | Temp: " + (S.temp_max != null ? S.temp_max + "°C" : "-") + " | RAM: " + r + " | GPU: " + (S.gpu ?? "-");
  $("ts").textContent = "Última act: " + S.ts;

  const n = {};
  S.items.forEach(i => n[i.type] = (n[i.type] || 0) + 1);

  const sysCount = S.items.filter(i => i.is_system).length;
  const critCount = S.items.filter(i => i.critical).length;
  const userCount = S.items.filter(i => !i.is_system).length;

  $("cnt").replaceChildren();
  const sUser = el("span", null, "📦 Usuario: " + userCount);
  sUser.style.color = "#10b981";
  const sSys = el("span", null, "🛡️ Sistema: " + sysCount + (critCount ? " (" + critCount + " críticos)" : ""));
  sSys.style.color = "#94a3b8";
  $("cnt").append(sUser, sSys);

  for (const k in CAT) {
    const s = el("span", null, CAT[k][0] + ": " + (n[k] || 0));
    s.style.color = "var(" + CAT[k][1] + ")";
    $("cnt").append(s);
  }

  updateSysButton();

  const g = $("grid");
  g.replaceChildren();

  S.items.filter(i => {
    if (hideSystem && i.is_system) return false;
    if (cat === "__user__" && i.is_system) return false;
    if (cat === "__system__" && !i.is_system) return false;
    if (cat === "__critical__" && !i.critical) return false;
    if (cat && !cat.startsWith("__") && i.type !== cat) return false;
    if (sf) {
      if (sf === "DOWN" && !["DOWN", "FAIL"].includes(st(i.status))) return false;
      if (sf !== "DOWN" && st(i.status) !== sf) return false;
    }
    if (bf && i.autostart !== bf) return false;
    if (q) {
      const hay = (i.name + " " + (i.alias || "") + " " + (i.ref || "") + " " + (i.desc || "") + " " + (i.folder || "") + " " + (i.cwd || "") + " " + (i.docker_container || "")).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  })
  .sort((a, b) => {
    if (a.is_system !== b.is_system) return a.is_system ? 1 : -1;
    const so = x => st(x.status) === "DOWN" || st(x.status) === "FAIL" ? 0 : st(x.status) === "UP" ? 1 : 2;
    return so(a) - so(b) || (b.cpu_p95 || 0) - (a.cpu_p95 || 0) || a.name.localeCompare(b.name);
  })
  .forEach(i => {
    const c = (CAT[i.type] || ["?", "--in"]);
    const card = el("div", "card");
    card.style.setProperty("--c", "var(" + c[1] + ")");

    // Fila 1: Tipo, Badges de Estado y Botón de 3 puntos (⋮)
    const r1 = el("div", "r1");
    r1.append(el("span", "tag", c[0]));

    const pills = el("div", "pills");
    pills.append(el("span", "pill " + st(i.status), i.blocked ? "🔒 BLOQUEADO" : st(i.status)));

    if (i.critical) {
      pills.append(el("span", "pill pill-crit", "⚠️ CRÍTICO (NO TOCAR)"));
      card.classList.add("card-crit");
    } else if (i.is_system) {
      pills.append(el("span", "pill pill-sys", "🛡️ SISTEMA"));
      card.classList.add("card-sys");
    } else {
      pills.append(el("span", "pill pill-user", "📦 USUARIO"));
      card.classList.add("card-user");
    }

    if (i.autostart === "enabled") {
      pills.append(el("span", "pill auto-on", "⚡ INICIO: SI"));
    } else if (i.autostart === "disabled") {
      pills.append(el("span", "pill auto-off", "🚫 INICIO: NO"));
    }

    const dots = el("button", "dots-btn", "⋮");
    dots.title = "Opciones rápidas";
    dots.onclick = (e) => {
      e.stopPropagation();
      openMenu(dots, i);
    };
    pills.append(dots);
    r1.append(pills);
    card.append(r1);

    // Título y Nombre
    const nm = el("div", "nm");
    if (i.alias) {
      nm.append(el("span", "al-title", "🏷️ " + i.alias));
      nm.append(el("small", "orig-sub", "(" + i.name + ")"));
    } else if (i.folder && i.type === "port") {
      nm.append(el("span", "al-title", "📁 " + i.folder));
      nm.append(el("small", "orig-sub", "(" + i.name + ")"));
    } else if (i.docker_container && i.type === "port") {
      nm.append(el("span", "al-title", "🐳 " + i.docker_container));
      nm.append(el("small", "orig-sub", "(" + i.name + ")"));
    } else {
      nm.textContent = i.name;
    }
    card.append(nm);

    // Insignia de Carpeta o Contenedor si existe
    if (i.folder) {
      const fBox = el("div", "folder-badge", "📁 " + i.folder + " " + (i.cwd ? "• " + i.cwd : ""));
      fBox.title = i.cwd || i.folder;
      card.append(fBox);
    } else if (i.docker_container) {
      const dBox = el("div", "docker-badge", "🐳 Docker: " + i.docker_container);
      card.append(dBox);
    }

    // Referencia / Qué hace
    if (i.ref) {
      card.append(el("div", "rf", "💡 " + i.ref));
    } else if (i.desc) {
      card.append(el("div", "ds", i.desc));
    }

    // Métricas CPU / RAM
    const m = el("div", "mt mu");
    m.append(el("span", null, "CPU: " + fmtCpu(i.cpu_p95)));
    m.append(el("span", null, "RAM: " + fmtMem(i.mem_mb)));
    if (i.gpu) m.append(el("span", "gpu", "GPU"));
    card.append(m);

    // Botones rápidos directos en el cuadro
    const actRow = el("div", "card-btns");
    actRow.onclick = e => e.stopPropagation();

    if (["service", "container", "timer", "process"].includes(i.type)) {
      if (st(i.status) === "UP") {
        const bDown = el("button", "btn-down", "⬇️ Bajar");
        bDown.onclick = async () => executeQuick(i.key, "down");
        actRow.append(bDown);
      } else {
        const bUp = el("button", "btn-up", "⬆️ Subir");
        bUp.onclick = async () => executeQuick(i.key, "up");
        actRow.append(bUp);
      }
    }

    if (["service", "container", "timer"].includes(i.type)) {
      if (i.autostart === "enabled") {
        const bDis = el("button", "btn-disauto", "🚫 Deshabilitar");
        bDis.title = "Desactivar inicio automático";
        bDis.onclick = async () => executeQuick(i.key, "disable");
        actRow.append(bDis);
      } else {
        const bEn = el("button", "btn-auto", "⚡ Habilitar");
        bEn.title = "Activar inicio automático";
        bEn.onclick = async () => executeQuick(i.key, "enable");
        actRow.append(bEn);
      }
    }

    if (i.type === "port") {
      if (st(i.status) === "UP") {
        const bClose = el("button", "btn-down", "🛑 Cerrar");
        bClose.title = "Cerrar proceso o detener contenedor en este puerto";
        bClose.onclick = async () => executeQuick(i.key, "down");
        actRow.append(bClose);
      } else {
        const bOpen = el("button", "btn-up", "⬆️ Abrir");
        bOpen.title = "Volver a abrir o iniciar puerto";
        bOpen.onclick = async () => executeQuick(i.key, "up");
        actRow.append(bOpen);
      }

      if (i.blocked) {
        const bUnb = el("button", "btn-up", "🔓 Desbloquear");
        bUnb.title = "Quitar bloqueo de firewall en este puerto";
        bUnb.onclick = async () => executeQuick(i.key, "unblock");
        actRow.append(bUnb);
      } else {
        const bBlk = el("button", "btn-down", "🔒 Bloquear");
        bBlk.style.background = "#3b1116";
        bBlk.style.borderColor = "#991b1b";
        bBlk.title = "Bloquear puerto con firewall";
        bBlk.onclick = async () => executeQuick(i.key, "block");
        actRow.append(bBlk);
      }

      if (i.autostart === "enabled") {
        const bDis = el("button", "btn-disauto", "🚫 Inhabilitar");
        bDis.title = "Inhabilitar auto-arranque (restart=no)";
        bDis.onclick = async () => executeQuick(i.key, "disable");
        actRow.append(bDis);
      } else if (i.autostart === "disabled") {
        const bEn = el("button", "btn-auto", "⚡ Habilitar");
        bEn.title = "Habilitar auto-arranque (restart=unless-stopped)";
        bEn.onclick = async () => executeQuick(i.key, "enable");
        actRow.append(bEn);
      }
    }

    if (actRow.children.length > 0) {
      card.append(actRow);
    }

    // Clic en la tarjeta abre el detalle completo
    card.onclick = () => openDlg(i.key);
    g.append(card);
  });

  const h = $("hist");
  const bot = h.scrollTop + h.clientHeight >= h.scrollHeight - 10;
  h.textContent = S.history.join("\n");
  if (bot) h.scrollTop = h.scrollHeight;

  if (cur && $("dlg").open && !pending) fillDlg();
}

function openMenu(btn, item) {
  if (activeMenu) { activeMenu.remove(); activeMenu = null; }
  const menu = el("div", "dropdown-menu");
  menu.onclick = e => e.stopPropagation();

  const isUp = st(item.status) === "UP";
  if (["service", "container", "timer", "process"].includes(item.type)) {
    if (isUp) {
      const mDown = el("button", null, "⬇️ Bajar (Detener)");
      mDown.onclick = () => { menu.remove(); executeQuick(item.key, "down"); };
      menu.append(mDown);
    } else {
      const mUp = el("button", null, "⬆️ Subir (Iniciar)");
      mUp.onclick = () => { menu.remove(); executeQuick(item.key, "up"); };
      menu.append(mUp);
    }
  }

  if (["service", "container", "timer"].includes(item.type)) {
    if (item.autostart === "enabled") {
      const mDis = el("button", null, "🚫 Deshabilitar al Inicio");
      mDis.onclick = () => { menu.remove(); executeQuick(item.key, "disable"); };
      menu.append(mDis);
    } else {
      const mEn = el("button", null, "⚡ Habilitar al Inicio");
      mEn.onclick = () => { menu.remove(); executeQuick(item.key, "enable"); };
      menu.append(mEn);
    }
  }

  if (item.type === "port") {
    if (isUp) {
      const mDown = el("button", null, "🛑 Cerrar Puerto (Detener)");
      mDown.onclick = () => { menu.remove(); executeQuick(item.key, "down"); };
      menu.append(mDown);
    } else {
      const mUp = el("button", null, "⬆️ Volver a Abrir Puerto");
      mUp.onclick = () => { menu.remove(); executeQuick(item.key, "up"); };
      menu.append(mUp);
    }

    if (item.blocked) {
      const mUnb = el("button", null, "🔓 Desbloquear en Firewall");
      mUnb.onclick = () => { menu.remove(); executeQuick(item.key, "unblock"); };
      menu.append(mUnb);
    } else {
      const mBlk = el("button", null, "🔒 Bloquear en Firewall");
      mBlk.onclick = () => { menu.remove(); executeQuick(item.key, "block"); };
      menu.append(mBlk);
    }

    if (item.autostart === "enabled") {
      const mDis = el("button", null, "🚫 Inhabilitar al Inicio");
      mDis.onclick = () => { menu.remove(); executeQuick(item.key, "disable"); };
      menu.append(mDis);
    } else if (item.autostart === "disabled") {
      const mEn = el("button", null, "⚡ Habilitar al Inicio");
      mEn.onclick = () => { menu.remove(); executeQuick(item.key, "enable"); };
      menu.append(mEn);
    }
  }

  menu.append(el("hr"));

  const mEdit = el("button", null, "✏️ Cambiar Nombre / Qué hace");
  mEdit.onclick = () => { menu.remove(); openDlg(item.key); };
  menu.append(mEdit);

  const mDet = el("button", null, "ℹ️ Ver Datos Completos");
  mDet.onclick = () => { menu.remove(); openDlg(item.key); };
  menu.append(mDet);

  btn.parentElement.parentElement.parentElement.append(menu);
  activeMenu = menu;
}

async function executeQuick(key, action) {
  cur = key;
  const i = S && S.items ? S.items.find(x => x.key === key) : null;
  if (i && i.critical && ["down", "kill"].includes(action)) {
    const ok = confirm(`⚠️ ADVERTENCIA DE SEGURIDAD:\n\n'${i.name}' es un componente CRÍTICO y vital del sistema operativo (kernel, red, pantalla o login).\n\nDetenerlo puede desestabilizar Linux, congelar la pantalla o cortar tu sesión.\n\n¿Estás completamente seguro de forzar la detención?`);
    if (!ok) return;
    const res = await post(action, false, true);
    showOut(res, action);
    poll();
    return;
  }
  const res = await post(action, false, false);
  showOut(res, action);
  poll();
}

function fillDlg() {
  const i = S.items.find(x => x.key === cur);
  if (!i) return;
  const c = CAT[i.type] || ["?"];

  // Header del modal
  const hBox = el("div");
  const tit = el("b", null, (i.alias ? "🏷️ " + i.alias : (i.folder ? "📁 " + i.folder : (i.docker_container ? "🐳 " + i.docker_container : c[0] + "  " + i.name))));
  tit.style.fontSize = "16px";
  hBox.append(tit, document.createTextNode("  "), el("span", "pill " + st(i.status), i.blocked ? "🔒 BLOQUEADO" : st(i.status)));

  if (i.autostart === "enabled") {
    hBox.append(document.createTextNode(" "), el("span", "pill auto-on", "⚡ INICIO: HABILITADO"));
  } else if (i.autostart === "disabled") {
    hBox.append(document.createTextNode(" "), el("span", "pill auto-off", "🚫 INICIO: DESHABILITADO"));
  }

  if (i.critical) {
    hBox.append(el("div", "warn-critical", "⚠️ ATENCIÓN: Componente vital del sistema operativo. ¡NO TOCAR NI DETENER!"));
  } else if (i.is_system) {
    hBox.append(el("div", "warn-system", "🛡️ Servicio interno de mantenimiento de Linux / Sistema Operativo."));
  } else {
    hBox.append(el("div", "warn-user", "📦 Componente de Usuario / Aplicación (seguro de gestionar)."));
  }
  $("mh").replaceChildren(hBox);

  // Cuerpo del modal
  const bBox = el("div");

  // Formulario para editar Nombre y Referencia
  const editBox = el("div", "edit-box");
  editBox.append(el("b", null, "✏️ Personalizar Identificación"));

  const row1 = el("div", "edit-row");
  row1.append(el("label", null, "Nombre Amigable:"));
  const inpAl = el("input");
  inpAl.id = "inpAlias";
  inpAl.value = i.alias || "";
  inpAl.placeholder = i.folder ? "Ej: " + i.folder : (i.docker_container ? "Ej: " + i.docker_container : "Ej: Nombre personalizado");
  row1.append(inpAl);
  editBox.append(row1);

  const row2 = el("div", "edit-row");
  row2.append(el("label", null, "Referencia / Qué hace:"));
  const inpRef = el("input");
  inpRef.id = "inpRef";
  inpRef.value = i.ref || "";
  inpRef.placeholder = "Ej: Servidor de autenticación y SSO para usuarios";
  row2.append(inpRef);
  editBox.append(row2);

  const bSave = el("button", "btn-up", "💾 Guardar Cambios");
  bSave.onclick = async () => {
    bSave.textContent = "Guardando...";
    await fetch("/api/alias", {
      method: "POST",
      headers: { "X-Token": TOKEN, "Content-Type": "application/json" },
      body: JSON.stringify({ key: cur, alias: inpAl.value.trim(), ref: inpRef.value.trim() })
    });
    bSave.textContent = "¡Guardado con éxito!";
    setTimeout(() => { bSave.textContent = "💾 Guardar Cambios"; }, 1500);
    poll();
  };
  editBox.append(bSave);
  bBox.append(editBox);

  // Tarjeta explicativa de qué es
  const infoCard = el("div", "info-card");
  infoCard.append(el("b", null, "💡 Contexto y Función:"));
  infoCard.append(el("div", null, i.ref || "Componente estándar del sistema"));
  bBox.append(infoCard);

  // Tabla con todos los datos técnicos
  const t = el("table");
  const add = (k, v) => {
    if (v === undefined || v === null || v === "") return;
    const r = el("tr");
    r.append(el("td", null, k), el("td", null, typeof v === "object" ? JSON.stringify(v) : String(v)));
    t.append(r);
  };

  add("Nombre Técnico", i.name);
  add("Tipo", i.type.toUpperCase());
  add("Estado Actual", i.blocked ? "BLOQUEADO EN FIREWALL" : st(i.status));
  if (i.folder) add("Carpeta de Origen", i.folder);
  if (i.cwd) add("Ruta Completa (CWD)", i.cwd);
  if (i.docker_container) add("Contenedor Docker", i.docker_container);
  add("Arranque al Inicio", i.autostart === "enabled" ? "Habilitado (arranca automáticamente)" : i.autostart === "disabled" ? "Deshabilitado (no arranca solo)" : "-");
  add("CPU p95", fmtCpu(i.cpu_p95));
  add("RAM Promedio", fmtMem(i.mem_mb));
  add("GPU Acelerada", i.gpu ? "Sí" : "No");

  for (const [k, v] of Object.entries(i.detail.inventario || {})) {
    if (!["folder", "cwd", "docker_container"].includes(k)) add(k, v);
  }
  for (const [k, v] of Object.entries(i.detail.metricas || {})) {
    if (!(k in (i.detail.inventario || {}))) add(k, v);
  }
  bBox.append(t);

  $("mb").replaceChildren(bBox);

  // Visibilidad y textos de los botones en el modal
  const isPort = i.type === "port";
  $("bKill").style.display = (["port", "process"].includes(i.type) && i.detail?.inventario?.pid) ? "" : "none";
  $("bDown").style.display = "";
  $("bDown").textContent = isPort ? "🛑 Cerrar Puerto" : "⬇️ Bajar (Detener)";
  $("bUp").style.display = "";
  $("bUp").textContent = isPort ? "⬆️ Abrir Puerto" : "⬆️ Subir (Iniciar)";

  $("bBlock").style.display = isPort && !i.blocked ? "" : "none";
  $("bUnblock").style.display = isPort && i.blocked ? "" : "none";

  const canAutostart = ["service", "container", "timer"].includes(i.type) || (isPort && (i.docker_container || i.autostart !== "-"));
  $("bEnable").style.display = canAutostart ? "" : "none";
  $("bDisable").style.display = canAutostart ? "" : "none";
}

function openDlg(k) {
  cur = k;
  pending = null;
  fillDlg();
  $("dlg").showModal();
}

async function post(action, confirm, crit) {
  const r = await fetch("/api/action", {
    method: "POST",
    headers: { "X-Token": TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify({ key: cur, action, confirm, critical_ok: crit })
  });
  return r.json();
}

function showOut(res, action) {
  const pre = el("pre", null, res.msg || "");
  const old = $("mb").querySelector("pre");
  if (old) old.remove();
  $("mb").append(pre);

  const oldc = $("mb").querySelector(".cf");
  if (oldc) oldc.remove();

  if (res.ok && res.preview) {
    pending = action;
    const d = el("div", "cf");
    d.append(el("p", "warn", "DRY-RUN: Estos son los comandos. ¿Aplicar realmente?"));
    const y = el("button", "danger", "Confirmar y Aplicar");
    const n = el("button", null, "Cancelar");
    y.onclick = async () => {
      const r = await post(action, true, true);
      pending = null;
      showOut(r, action);
      poll();
    };
    n.onclick = () => { pending = null; d.remove(); pre.remove(); };
    d.append(y, document.createTextNode(" "), n);
    $("mb").append(d);
  } else if (res.needs_critical) {
    pending = action;
    const d = el("div", "cf");
    d.append(el("p", "warn", res.msg));
    const y = el("button", "danger", "Entiendo, Continuar");
    const n = el("button", null, "Cancelar");
    y.onclick = async () => {
      const r = await post(action, false, true);
      showOut(r, action);
      poll();
    };
    n.onclick = () => { pending = null; d.remove(); pre.remove(); };
    d.append(y, document.createTextNode(" "), n);
    $("mb").append(d);
  } else {
    pending = null;
    poll();
  }
}

for (const [id, a] of [
  ["bDown", "down"],
  ["bUp", "up"],
  ["bEnable", "enable"],
  ["bDisable", "disable"],
  ["bKill", "kill"],
  ["bBlock", "block"],
  ["bUnblock", "unblock"]
]) {
  $(id).onclick = async () => {
    showOut(await post(a, false, false), a);
  };
}

$("bClose").onclick = () => { pending = null; $("dlg").close(); };
$("bRefresh").onclick = poll;
$("bCollect").onclick = async () => {
  $("ts").textContent = "Recolectando métricas...";
  await fetch("/api/collect", { method: "POST", headers: { "X-Token": TOKEN } });
  setTimeout(poll, 4000);
};

$("bFilterSys").onclick = () => {
  hideSystem = !hideSystem;
  updateSysButton();
  render();
};

["q", "cat", "st", "boot"].forEach(i => $(i).oninput = render);

async function poll() {
  try {
    S = await (await fetch("/api/state")).json();
    render();
  } catch (e) {
    $("ts").textContent = "Sin conexión con el servidor";
  }
}

poll();
setInterval(poll, 5000);
</script></body></html>"""

if __name__ == "__main__":
    ap = argparse.ArgumentParser(prog="sysaudit web")
    ap.add_argument("--port", type=int, default=8088, help="puerto HTTP (por defecto 8088)")
    ap.add_argument("--apply", action="store_true", default=True, help="ejecutar comandos directamente")
    ap.add_argument("--dry-run", dest="apply", action="store_false", help="solo previsualizar comandos sin ejecutar")
    ap.add_argument("--no-browser", action="store_true", help="no abrir navegador automaticamente")
    a = ap.parse_args()
    web(a.port, a.apply, not a.no_browser)
