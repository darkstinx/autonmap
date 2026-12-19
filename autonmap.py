#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
autonmap.py - Reconocimiento con nmap por fases para CTF / homelab.

Fases:
  1. Descubrimiento de todos los puertos TCP (rápido, sin --open).
  2. Escaneo en profundidad (-sVC) de los puertos abiertos.
  Opcionales: reescaneo lento de filtrados, UDP top 100, scripts vuln y
  detección web (solo sugiere comandos, no los ejecuta).

Solo librería estándar. Requiere nmap y ejecutarse como root (Linux).
USAR SOLO EN MÁQUINAS PROPIAS O AUTORIZADAS.
"""

import ipaddress
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

# ============================================================================
# CONFIGURACIÓN (editar a mano)
# ============================================================================
RUTA_BASE = "."            # Carpeta donde se crearán <maquina>/scan_<fecha>/
MAX_HOSTS = 256            # Límite de hosts al expandir rangos CIDR
MAX_FILTRADOS_LENTO = 200  # Por encima de esto, pedir confirmación al reescaneo -T2

WORDLIST_GOBUSTER = "/usr/share/wordlists/dirb/common.txt"
WORDLIST_FEROX = "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"


# ============================================================================
# COLORES Y MENSAJES
# ============================================================================
class Color:
    """Códigos ANSI; se desactivan si la salida no es una terminal."""
    _on = sys.stdout.isatty()
    ROJO = "\033[91m" if _on else ""
    VERDE = "\033[92m" if _on else ""
    AMARILLO = "\033[93m" if _on else ""
    AZUL = "\033[94m" if _on else ""
    CIAN = "\033[96m" if _on else ""
    NEGRITA = "\033[1m" if _on else ""
    FIN = "\033[0m" if _on else ""


def info(msg):
    print(f"{Color.AZUL}[*]{Color.FIN} {msg}")


def ok(msg):
    print(f"{Color.VERDE}[+]{Color.FIN} {msg}")


def aviso(msg):
    print(f"{Color.AMARILLO}[!]{Color.FIN} {msg}")


def error(msg):
    print(f"{Color.ROJO}[-]{Color.FIN} {msg}", file=sys.stderr)


def titulo(msg):
    print(f"\n{Color.NEGRITA}{Color.CIAN}=== {msg} ==={Color.FIN}")


def formatear_duracion(segundos):
    """Convierte segundos en '1h 02m 03s' / '2m 05s' / '4.2s'."""
    if segundos < 60:
        return f"{segundos:.1f}s"
    m, s = divmod(int(segundos), 60)
    h, m = divmod(m, 60)
    return f"{h}h {m:02d}m {s:02d}s" if h else f"{m}m {s:02d}s"


# ============================================================================
# ENTRADA DEL USUARIO
# ============================================================================
def preguntar_sn(pregunta, defecto=False):
    """Pregunta s/n; Enter devuelve el valor por defecto."""
    sufijo = "[S/n]" if defecto else "[s/N]"
    while True:
        r = input(f"{Color.CIAN}[?]{Color.FIN} {pregunta} {sufijo}: ").strip().lower()
        if not r:
            return defecto
        if r in ("s", "si", "sí", "y", "yes"):
            return True
        if r in ("n", "no"):
            return False
        aviso("Responde 's' o 'n'.")


def sanear_nombre(nombre):
    """Deja solo letras, números, '.', '_' y '-'; elimina '..' y '/'."""
    nombre = nombre.strip().replace("..", "").replace("/", "_").replace("\\", "_")
    nombre = re.sub(r"[^A-Za-z0-9._-]+", "_", nombre)
    return nombre.strip("._-")[:64]


def pedir_nombre_maquina():
    while True:
        nombre = sanear_nombre(input(f"{Color.CIAN}[?]{Color.FIN} Nombre de la máquina (p. ej. Lame): "))
        if nombre:
            return nombre
        aviso("Nombre vacío o no válido tras sanearlo. Inténtalo de nuevo.")


def pedir_ips():
    """Acepta IPs separadas por coma y/o rangos CIDR. Devuelve lista sin duplicados."""
    while True:
        bruto = input(f"{Color.CIAN}[?]{Color.FIN} IP(s) objetivo (coma o CIDR): ").strip()
        ips, valido = [], True
        for parte in filter(None, (p.strip() for p in bruto.split(","))):
            try:
                if "/" in parte:
                    red = ipaddress.ip_network(parte, strict=False)
                    if red.num_addresses > MAX_HOSTS + 2:
                        error(f"{parte}: demasiados hosts (máx. {MAX_HOSTS}).")
                        valido = False
                        break
                    hosts = list(red.hosts()) or [red.network_address]
                    ips.extend(hosts)
                else:
                    ips.append(ipaddress.ip_address(parte))
            except ValueError:
                error(f"'{parte}' no es una IP ni un rango CIDR válido.")
                valido = False
                break
        ips = list(dict.fromkeys(ips))  # quitar duplicados manteniendo el orden
        if valido and ips:
            if len(ips) > 1:
                info(f"{len(ips)} objetivos: {', '.join(map(str, ips[:10]))}{' ...' if len(ips) > 10 else ''}")
                if len(ips) > 16 and not preguntar_sn("Son muchos hosts, ¿continuar?"):
                    continue
            return ips
        if valido:
            aviso("No se ha introducido ninguna IP.")


def pedir_opciones():
    titulo("Fases opcionales")
    return {
        "udp": preguntar_sn("¿Escaneo UDP (top 100)?"),
        "lento": preguntar_sn("¿Reescaneo lento (-T2) de puertos filtrados?"),
        "vuln": preguntar_sn("¿Scripts NSE 'vuln' sobre los abiertos?", defecto=True),
        "web": preguntar_sn("¿Detección web y sugerencia de comandos?", defecto=True),
    }


# ============================================================================
# REQUISITOS Y CARPETAS
# ============================================================================
def comprobar_requisitos():
    """Aborta si falta nmap o si no somos root."""
    if shutil.which("nmap") is None:
        error("nmap no está instalado o no está en el PATH (sudo apt install nmap).")
        sys.exit(1)
    if not hasattr(os, "geteuid"):
        error("Este script está pensado para Linux (os.geteuid no disponible).")
        sys.exit(1)
    if os.geteuid() != 0:
        error("Se necesita root para -sS/-sU. Ejecuta: sudo python3 " + sys.argv[0])
        sys.exit(1)


def crear_carpeta(nombre_maquina, ips):
    """
    Crea RUTA_BASE/<maquina>/scan_<YYYY-MM-DD_HHMM>/ y, si hay varias IPs,
    una subcarpeta por IP. Devuelve {ip: Path}.
    """
    base = Path(RUTA_BASE).expanduser().resolve()
    sello = datetime.now().strftime("%Y-%m-%d_%H%M")
    raiz = (base / nombre_maquina / f"scan_{sello}").resolve()
    # Defensa extra: la carpeta debe quedar dentro de RUTA_BASE
    if base not in raiz.parents:
        error(f"Ruta resultante fuera de RUTA_BASE: {raiz}")
        sys.exit(1)
    raiz.mkdir(parents=True, exist_ok=True)

    carpetas = {}
    for ip in ips:
        destino = raiz / str(ip).replace(":", "_") if len(ips) > 1 else raiz
        destino.mkdir(parents=True, exist_ok=True)
        carpetas[ip] = destino
    ok(f"Carpeta de trabajo: {raiz}")
    return carpetas


# ============================================================================
# EJECUCIÓN DE NMAP Y PARSEO DE XML
# ============================================================================
# Líneas de estadísticas que nmap imprime con --stats-every, p. ej.:
#   "SYN Stealth Scan Timing: About 42.10% done; ETC: 12:03 (0:00:41 remaining)"
RE_PROGRESO = re.compile(r"^(?P<fase>.+?) Timing: About (?P<pct>[\d.]+)% done"
                         r"(?:; ETC: \S+ \((?P<resta>[\d:]+) remaining\))?")
RE_RUIDO_STATS = re.compile(r"^(Stats: |NSE: Active NSE Script Threads|\s*$)")


class BarraProgreso:
    """Barra de progreso en una sola línea, redibujada con '\\r'."""

    def __init__(self, etiqueta):
        self.etiqueta = etiqueta
        self.inicio = time.monotonic()
        self.activa = sys.stdout.isatty()
        self.visible = False
        # Si la terminal no admite Unicode, usar caracteres ASCII
        try:
            "█░·".encode(sys.stdout.encoding or "ascii")
            self.lleno, self.vacio = "█", "░"
        except (UnicodeEncodeError, LookupError):
            self.lleno, self.vacio = "#", "-"

    def dibujar(self, pct, subfase="", resta=""):
        if not self.activa:
            return
        ancho_term = shutil.get_terminal_size((100, 20)).columns
        transcurrido = formatear_duracion(time.monotonic() - self.inicio)
        sep = " · " if self.lleno == "█" else " | "
        cola = f" {pct:5.1f}%{sep}{subfase or 'escaneando'}{sep}{transcurrido}"
        cola += f"{sep}quedan {resta}" if resta else ""
        cabeza = f"{Color.AZUL}[{self.etiqueta}]{Color.FIN} "
        ancho_barra = max(10, min(40, ancho_term - len(self.etiqueta) - len(cola) - 6))
        llenos = int(ancho_barra * pct / 100)
        barra = f"{Color.VERDE}{self.lleno * llenos}{Color.FIN}{self.vacio * (ancho_barra - llenos)}"
        sys.stdout.write(f"\r\033[K{cabeza}{barra}{cola}")
        sys.stdout.flush()
        self.visible = True

    def limpiar(self):
        """Borra la barra para imprimir otra línea encima."""
        if self.visible:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()
            self.visible = False


def ejecutar_nmap(cmd, etiqueta):
    """
    Lanza nmap (lista, sin shell) mostrando una barra de progreso.
    Se añade --stats-every para que nmap informe del % cada pocos segundos;
    esas líneas alimentan la barra y el resto de la salida se muestra normal.
    Devuelve (exito, duración_en_segundos).
    """
    info(f"{etiqueta}: {Color.NEGRITA}{' '.join(cmd)}{Color.FIN}")
    cmd = cmd[:1] + ["--stats-every", "2s"] + cmd[1:]
    inicio = time.monotonic()
    barra = BarraProgreso(etiqueta)
    proc = None
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, errors="replace")
        pct, subfase, resta = 0.0, "", ""
        barra.dibujar(pct)
        for linea in proc.stdout:
            linea = linea.rstrip("\n")
            m = RE_PROGRESO.match(linea)
            if m:
                pct, subfase, resta = float(m["pct"]), m["fase"], m["resta"] or ""
                barra.dibujar(pct, subfase, resta)
            elif not RE_RUIDO_STATS.match(linea):
                barra.limpiar()
                print(linea)
                barra.dibujar(pct, subfase, resta)
        proc.wait()
        if proc.returncode == 0:
            barra.dibujar(100.0, "completado")
        barra.limpiar()
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, cmd)
        exito = True
    except subprocess.CalledProcessError as e:
        error(f"{etiqueta}: nmap terminó con código {e.returncode}.")
        exito = False
    except OSError as e:
        barra.limpiar()
        error(f"{etiqueta}: no se pudo ejecutar nmap ({e}).")
        exito = False
    finally:
        # Ctrl+C u otro error: no dejar nmap huérfano ni la barra a medias
        barra.limpiar()
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    dur = time.monotonic() - inicio
    (ok if exito else aviso)(f"{etiqueta} finalizada en {formatear_duracion(dur)}")
    return exito, dur


def nmap_base(ip):
    """Prefijo común: añade -6 si el objetivo es IPv6."""
    return ["nmap", "-6"] if ip.version == 6 else ["nmap"]


def expandir_rangos(texto):
    """'1-3,8,10-11' -> [1, 2, 3, 8, 10, 11]"""
    puertos = []
    for trozo in filter(None, (t.strip() for t in texto.split(","))):
        if "-" in trozo:
            a, b = trozo.split("-", 1)
            puertos.extend(range(int(a), int(b) + 1))
        else:
            puertos.append(int(trozo))
    return puertos


def parsear_xml(ruta):
    """
    Lee un XML de nmap y devuelve:
      {"puertos": [ {puerto, proto, estado, servicio, version, tunnel, scripts{id: salida}} ],
       "extra": {estado: [puertos]},          # puertos agrupados en <extraports>
       "hostscripts": {id: salida}}
    Devuelve None si el archivo no existe, está vacío o está corrupto.
    """
    ruta = Path(ruta)
    if not ruta.is_file() or ruta.stat().st_size == 0:
        aviso(f"XML vacío o inexistente: {ruta.name}")
        return None
    try:
        raiz = ET.parse(ruta).getroot()
    except ET.ParseError as e:
        aviso(f"XML corrupto o incompleto ({ruta.name}): {e}")
        return None

    datos = {"puertos": [], "extra": {}, "hostscripts": {}}
    for host in raiz.findall("host"):
        puertos = host.find("ports")
        if puertos is not None:
            for p in puertos.findall("port"):
                est = p.find("state")
                srv = p.find("service")
                srv_attr = srv.attrib if srv is not None else {}
                version = " ".join(filter(None, [
                    srv_attr.get("product", ""),
                    srv_attr.get("version", ""),
                    f"({srv_attr['extrainfo']})" if srv_attr.get("extrainfo") else "",
                ]))
                datos["puertos"].append({
                    "puerto": int(p.get("portid")),
                    "proto": p.get("protocol", "tcp"),
                    "estado": est.get("state", "?") if est is not None else "?",
                    "servicio": srv_attr.get("name", "desconocido"),
                    "tunnel": srv_attr.get("tunnel", ""),
                    "version": version,
                    "scripts": {s.get("id"): (s.get("output") or "").strip() for s in p.findall("script")},
                })
            # Nmap agrupa los puertos de un mismo estado en <extraports>;
            # las versiones recientes incluyen el atributo "ports" con los rangos.
            for ep in puertos.findall("extraports"):
                estado = ep.get("state", "?")
                for er in ep.findall("extrareasons"):
                    if er.get("ports"):
                        datos["extra"].setdefault(estado, []).extend(expandir_rangos(er.get("ports")))
        hs = host.find("hostscript")
        if hs is not None:
            for s in hs.findall("script"):
                datos["hostscripts"][s.get("id")] = (s.get("output") or "").strip()
    return datos


def mapa_estados(datos):
    """{puerto: estado} combinando puertos individuales y <extraports>."""
    estados = {}
    if not datos:
        return estados
    for estado, lista in datos["extra"].items():
        for p in lista:
            estados[p] = estado
    for p in datos["puertos"]:
        estados[p["puerto"]] = p["estado"]
    return estados


# ============================================================================
# FASES
# ============================================================================
def fase1(ip, carpeta, ctx):
    """Descubrimiento de todos los puertos TCP. Rellena ctx con abiertos/filtrados."""
    titulo(f"FASE 1 · Descubrimiento TCP ({ip})")
    cmd = nmap_base(ip) + ["-p-", "-sS", "--min-rate", "4000", "-n", "-Pn", "-T4", str(ip),
                           "-oN", str(carpeta / "fase1.nmap"), "-oX", str(carpeta / "fase1.xml")]
    ctx["comandos"]["Fase 1"] = " ".join(cmd)
    _, ctx["duraciones"]["Fase 1"] = ejecutar_nmap(cmd, "Fase 1")

    estados = mapa_estados(parsear_xml(carpeta / "fase1.xml"))
    ctx["abiertos"] = sorted(p for p, e in estados.items() if e == "open")
    ctx["filtrados"] = sorted(p for p, e in estados.items() if e in ("filtered", "open|filtered"))
    ctx["estados_fase1"] = estados

    ok(f"Abiertos: {', '.join(map(str, ctx['abiertos'])) or 'ninguno'}")
    if ctx["filtrados"]:
        muestra = ", ".join(map(str, ctx["filtrados"][:20]))
        aviso(f"Filtrados ({len(ctx['filtrados'])}): {muestra}{' ...' if len(ctx['filtrados']) > 20 else ''}")


def reescaneo_lento(ip, carpeta, ctx):
    """Reescanea los filtrados con -T2 para detectar falsos positivos de --min-rate."""
    filtrados = ctx["filtrados"]
    titulo(f"OPCIONAL · Reescaneo lento de filtrados ({ip})")
    if not filtrados:
        info("No hay puertos filtrados; se omite.")
        return
    if len(filtrados) > MAX_FILTRADOS_LENTO and not preguntar_sn(
            f"Hay {len(filtrados)} filtrados; con -T2 puede tardar mucho. ¿Continuar?"):
        aviso("Reescaneo lento omitido por el usuario.")
        return

    cmd = nmap_base(ip) + ["-sS", "-T2", "-Pn", "-n", "-p", ",".join(map(str, filtrados)), str(ip),
                           "-oN", str(carpeta / "reescaneo_filtrados.nmap"),
                           "-oX", str(carpeta / "reescaneo_filtrados.xml")]
    ctx["comandos"]["Reescaneo lento"] = " ".join(cmd)
    _, ctx["duraciones"]["Reescaneo lento"] = ejecutar_nmap(cmd, "Reescaneo lento")

    nuevos = mapa_estados(parsear_xml(carpeta / "reescaneo_filtrados.xml"))
    for p in filtrados:
        antes, ahora = ctx["estados_fase1"].get(p, "filtered"), nuevos.get(p)
        if ahora and ahora != antes:
            ctx["cambios"].append((p, antes, ahora))
    if ctx["cambios"]:
        for p, a, b in ctx["cambios"]:
            ok(f"Puerto {p}/tcp: {a} -> {b}")
        # Los que pasan a open se incorporan a los abiertos para la fase 2
        nuevos_abiertos = [p for p, _, b in ctx["cambios"] if b == "open"]
        ctx["abiertos"] = sorted(set(ctx["abiertos"]) | set(nuevos_abiertos))
        ctx["filtrados"] = [p for p in filtrados if nuevos.get(p, "filtered") in ("filtered", "open|filtered")]
    else:
        info("Ningún filtrado cambia de estado: no eran falsos positivos.")


def fase2(ip, carpeta, ctx):
    """Versiones y scripts por defecto sobre los abiertos."""
    titulo(f"FASE 2 · Escaneo en profundidad ({ip})")
    if not ctx["abiertos"]:
        aviso("No hay puertos TCP abiertos: se omiten la fase 2, vuln y detección web.")
        return
    cmd = nmap_base(ip) + ["-sVC", "-p", ",".join(map(str, ctx["abiertos"])), str(ip),
                           "-oN", str(carpeta / "fase2.nmap"), "-oX", str(carpeta / "fase2.xml")]
    ctx["comandos"]["Fase 2"] = " ".join(cmd)
    _, ctx["duraciones"]["Fase 2"] = ejecutar_nmap(cmd, "Fase 2")
    ctx["fase2"] = parsear_xml(carpeta / "fase2.xml")


def fase_udp(ip, carpeta, ctx):
    titulo(f"OPCIONAL · UDP top 100 ({ip})")
    cmd = nmap_base(ip) + ["-sU", "--top-ports", "100", "-n", "-Pn", str(ip),
                           "-oN", str(carpeta / "udp.nmap"), "-oX", str(carpeta / "udp.xml")]
    ctx["comandos"]["UDP"] = " ".join(cmd)
    _, ctx["duraciones"]["UDP"] = ejecutar_nmap(cmd, "UDP")
    ctx["udp"] = parsear_xml(carpeta / "udp.xml")
    if ctx["udp"]:
        abiertos = [p["puerto"] for p in ctx["udp"]["puertos"] if p["estado"] == "open"]
        ok(f"UDP abiertos: {', '.join(map(str, abiertos)) or 'ninguno confirmado'}")


def fase_vuln(ip, carpeta, ctx):
    titulo(f"OPCIONAL · Scripts vuln ({ip})")
    cmd = nmap_base(ip) + ["--script", "vuln", "-p", ",".join(map(str, ctx["abiertos"])), str(ip),
                           "-oN", str(carpeta / "vuln.nmap"), "-oX", str(carpeta / "vuln.xml")]
    ctx["comandos"]["Vuln"] = " ".join(cmd)
    _, ctx["duraciones"]["Vuln"] = ejecutar_nmap(cmd, "Vuln")
    ctx["vuln"] = parsear_xml(carpeta / "vuln.xml")


def deteccion_web(ip, ctx):
    """Detecta servicios HTTP(S) en la fase 2 y sugiere comandos (no los ejecuta)."""
    titulo(f"OPCIONAL · Detección web ({ip})")
    if not ctx["fase2"]:
        info("Sin datos de la fase 2; se omite.")
        return
    host = f"[{ip}]" if ip.version == 6 else str(ip)
    for p in ctx["fase2"]["puertos"]:
        nombre = p["servicio"].lower()
        if p["estado"] != "open" or "http" not in nombre or nombre.startswith("ncacn"):
            continue
        https = p["tunnel"] == "ssl" or "https" in nombre or p["puerto"] in (443, 8443)
        url = f"{'https' if https else 'http'}://{host}:{p['puerto']}/"
        k = " -k" if https else ""
        ctx["web"].append({
            "url": url,
            "comandos": [
                f"whatweb -a 3 {url}",
                f"gobuster dir -u {url} -w {WORDLIST_GOBUSTER} -t 50 -x php,txt,html{k}",
                f"feroxbuster -u {url} -w {WORDLIST_FEROX}{k}",
            ],
        })
    if not ctx["web"]:
        info("No se han detectado servicios web.")
    for w in ctx["web"]:
        ok(f"Web: {w['url']}")
        for c in w["comandos"]:
            print(f"    {Color.AMARILLO}{c}{Color.FIN}")


def fases_opcionales(ip, carpeta, opciones, ctx):
    """Fases opcionales que dependen (o no) de la fase 2."""
    if opciones["udp"]:
        fase_udp(ip, carpeta, ctx)
    if opciones["vuln"]:
        if ctx["abiertos"]:
            fase_vuln(ip, carpeta, ctx)
        else:
            aviso("Vuln omitido: no hay puertos abiertos.")
    if opciones["web"]:
        deteccion_web(ip, ctx)


# ============================================================================
# INFORMES
# ============================================================================
def filas_servicios(ctx):
    """Filas (puerto, proto, servicio, versión) de TCP (fase 2) + UDP abiertos."""
    filas = []
    if ctx["fase2"]:
        filas += [p for p in ctx["fase2"]["puertos"] if p["estado"] == "open"]
    elif ctx["abiertos"]:  # sin fase 2 válida: al menos los puertos de la fase 1
        filas += [{"puerto": p, "proto": "tcp", "servicio": "?", "version": "", "scripts": {}}
                  for p in ctx["abiertos"]]
    if ctx["udp"]:
        filas += [p for p in ctx["udp"]["puertos"] if p["estado"] == "open"]
    return sorted(filas, key=lambda f: (f["proto"], f["puerto"]))


def tabla_texto(filas):
    cab = ("PUERTO", "PROTO", "SERVICIO", "VERSIÓN")
    datos = [(str(f["puerto"]), f["proto"], f["servicio"], f["version"] or "-") for f in filas]
    anchos = [max(len(c), *(len(d[i]) for d in datos)) if datos else len(c) for i, c in enumerate(cab)]
    linea = lambda t: " | ".join(v.ljust(anchos[i]) for i, v in enumerate(t)).rstrip()
    sep = "-+-".join("-" * a for a in anchos)
    return "\n".join([linea(cab), sep] + [linea(d) for d in datos])


def bloque_scripts_texto(datos, cabecera):
    """Salidas NSE por puerto (y de host) en texto plano."""
    if not datos:
        return ""
    lineas = []
    for p in datos["puertos"]:
        for sid, salida in p["scripts"].items():
            lineas.append(f"[{p['puerto']}/{p['proto']}] {sid}:")
            lineas += [f"    {l}" for l in salida.splitlines()]
    for sid, salida in datos["hostscripts"].items():
        lineas.append(f"[host] {sid}:")
        lineas += [f"    {l}" for l in salida.splitlines()]
    return f"\n=== {cabecera} ===\n" + "\n".join(lineas) + "\n" if lineas else ""


def bloque_scripts_md(datos):
    if not datos:
        return "_Sin datos._\n"
    partes = []
    for p in datos["puertos"]:
        for sid, salida in p["scripts"].items():
            partes.append(f"**{p['puerto']}/{p['proto']} · `{sid}`**\n\n```\n{salida}\n```\n")
    for sid, salida in datos["hostscripts"].items():
        partes.append(f"**host · `{sid}`**\n\n```\n{salida}\n```\n")
    return "\n".join(partes) if partes else "_Ningún script devolvió resultados._\n"


def md_celda(texto):
    return str(texto).replace("|", "\\|") or "-"


def escribir_informes(ip, carpeta, nombre, ctx):
    """Genera resumen.txt, informe.md, filtrados.txt y puertos_abiertos.txt."""
    fin = datetime.now()
    duracion = formatear_duracion((fin - ctx["inicio"]).total_seconds())
    filas = filas_servicios(ctx)
    fecha = ctx["inicio"].strftime("%Y-%m-%d %H:%M")

    # --- puertos_abiertos.txt y filtrados.txt (listos para nmap -p) ---
    (carpeta / "puertos_abiertos.txt").write_text(",".join(map(str, ctx["abiertos"])) + "\n", encoding="utf-8")
    filt = ctx["filtrados"]
    (carpeta / "filtrados.txt").write_text(
        ("\n".join(map(str, filt)) + "\n" + ",".join(map(str, filt)) + "\n") if filt else "", encoding="utf-8")

    # --- resumen.txt ---
    txt = [f"Máquina: {nombre}", f"IP: {ip}", f"Fecha: {fecha}", f"Duración: {duracion}", "",
           tabla_texto(filas) if filas else "(sin puertos abiertos)"]
    txt.append(bloque_scripts_texto(ctx["fase2"], "Scripts NSE (fase 2)"))
    if ctx["vuln"]:
        txt.append(bloque_scripts_texto(ctx["vuln"], "Scripts vuln"))
    if ctx["cambios"]:
        txt.append("\n=== Reescaneo lento: cambios de estado ===")
        txt += [f"{p}/tcp: {a} -> {b}" for p, a, b in ctx["cambios"]]
    if ctx["web"]:
        txt.append("\n=== Web (comandos sugeridos) ===")
        for w in ctx["web"]:
            txt.append(w["url"])
            txt += [f"    {c}" for c in w["comandos"]]
    (carpeta / "resumen.txt").write_text("\n".join(txt).rstrip() + "\n", encoding="utf-8")

    # --- informe.md ---
    md = [f"# Informe de reconocimiento: {nombre}", "",
          "| Campo | Valor |", "|---|---|",
          f"| Máquina | {md_celda(nombre)} |", f"| IP | `{ip}` |",
          f"| Fecha | {fecha} |", f"| Duración total | {duracion} |", ""]
    if ctx["duraciones"]:
        md += ["**Duración por fase:** " + " · ".join(f"{k}: {formatear_duracion(v)}"
                                                      for k, v in ctx["duraciones"].items()), ""]

    md += ["## Fase 1 · Descubrimiento TCP", "",
           f"`{ctx['comandos'].get('Fase 1', '-')}`", "",
           f"- **Abiertos ({len(ctx['abiertos'])}):** {', '.join(map(str, ctx['abiertos'])) or 'ninguno'}",
           f"- **Filtrados ({len(filt)}):** "
           f"{(', '.join(map(str, filt[:50])) + (' …' if len(filt) > 50 else '')) or 'ninguno'}", ""]

    if "Reescaneo lento" in ctx["comandos"]:
        md += ["## Reescaneo lento de filtrados (-T2)", "", f"`{ctx['comandos']['Reescaneo lento']}`", ""]
        if ctx["cambios"]:
            md += ["| Puerto | Antes | Ahora |", "|---|---|---|"]
            md += [f"| {p}/tcp | {a} | **{b}** |" for p, a, b in ctx["cambios"]]
        else:
            md.append("Ningún puerto cambió de estado: los filtrados son reales.")
        md.append("")

    md += ["## Fase 2 · Servicios y versiones", ""]
    if filas:
        if "Fase 2" in ctx["comandos"]:
            md += [f"`{ctx['comandos']['Fase 2']}`", ""]
        md += ["| Puerto | Proto | Servicio | Versión |", "|---|---|---|---|"]
        md += [f"| {f['puerto']} | {f['proto']} | {md_celda(f['servicio'])} | {md_celda(f['version'])} |"
               for f in filas]
        md += ["", "### Scripts NSE", "", bloque_scripts_md(ctx["fase2"])]
    else:
        md += ["No se encontraron puertos abiertos.", ""]

    if "UDP" in ctx["comandos"]:
        md += ["## UDP (top 100)", "", f"`{ctx['comandos']['UDP']}`", ""]
        if ctx["udp"]:
            abiertos = [p for p in ctx["udp"]["puertos"] if p["estado"] == "open"]
            dudosos = sorted(p["puerto"] for p in ctx["udp"]["puertos"] if p["estado"] == "open|filtered")
            dudosos += sorted(ctx["udp"]["extra"].get("open|filtered", []))
            md.append(f"- **Abiertos:** {', '.join(str(p['puerto']) for p in abiertos) or 'ninguno'}")
            md.append(f"- **open\\|filtered:** {', '.join(map(str, dudosos)) or 'ninguno'}")
            md += ["", bloque_scripts_md(ctx["udp"])]
        else:
            md += ["_Sin datos._", ""]

    if "Vuln" in ctx["comandos"]:
        md += ["## Scripts vuln", "", f"`{ctx['comandos']['Vuln']}`", "", bloque_scripts_md(ctx["vuln"])]

    if ctx["web"]:
        md += ["## Servicios web (comandos sugeridos, no ejecutados)", ""]
        for w in ctx["web"]:
            md += [f"### {w['url']}", "", "```bash", *w["comandos"], "```", ""]

    md += ["## Archivos generados", "",
           *[f"- `{f.name}`" for f in sorted(carpeta.iterdir()) if f.is_file()],
           "- `informe.md`" if not (carpeta / "informe.md").exists() else ""]
    (carpeta / "informe.md").write_text("\n".join(md).rstrip() + "\n", encoding="utf-8")

    ok(f"Informes escritos en {carpeta} (resumen.txt, informe.md, filtrados.txt, puertos_abiertos.txt)")


# ============================================================================
# ORQUESTACIÓN
# ============================================================================
def procesar_ip(ip, carpeta, nombre, opciones):
    ctx = {"inicio": datetime.now(), "duraciones": {}, "comandos": {},
           "abiertos": [], "filtrados": [], "estados_fase1": {}, "cambios": [],
           "fase2": None, "udp": None, "vuln": None, "web": []}
    try:
        fase1(ip, carpeta, ctx)
        if opciones["lento"]:
            reescaneo_lento(ip, carpeta, ctx)   # antes de la fase 2 por si aparecen abiertos nuevos
        fase2(ip, carpeta, ctx)
        fases_opcionales(ip, carpeta, opciones, ctx)
    finally:
        # Se escriben los informes incluso si se interrumpe (Ctrl+C) a mitad
        escribir_informes(ip, carpeta, nombre, ctx)
    total = (datetime.now() - ctx["inicio"]).total_seconds()
    ok(f"{ip} completado en {formatear_duracion(total)}")


def main():
    print(f"{Color.NEGRITA}{Color.ROJO}"
          "⚠  Usar solo en máquinas propias o autorizadas (HTB, homelab...)."
          f"{Color.FIN}\n")
    comprobar_requisitos()

    nombre = pedir_nombre_maquina()
    ips = pedir_ips()
    opciones = pedir_opciones()
    carpetas = crear_carpeta(nombre, ips)

    inicio = time.monotonic()
    for ip in ips:
        procesar_ip(ip, carpetas[ip], nombre, opciones)
    titulo(f"Terminado en {formatear_duracion(time.monotonic() - inicio)}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        aviso("Interrumpido por el usuario (Ctrl+C). Los informes parciales se han guardado.")
        sys.exit(130)
    except EOFError:
        print()
        error("Entrada cerrada inesperadamente.")
        sys.exit(1)
