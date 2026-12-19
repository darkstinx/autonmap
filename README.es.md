# autonmap

[🇬🇧 Read in English](README.md)

Script interactivo en Python que automatiza la **fase de reconocimiento** de un pentest con `nmap`: descubrimiento rápido de todos los puertos TCP, escaneo de servicios en profundidad, fases opcionales (UDP, reescaneo lento, scripts NSE vuln) e informes limpios en texto y Markdown.

Creado como ayuda para mi estudio personal con máquinas tipo HTB y homelabs. Solo librería estándar, sin dependencias.

> ⚠️ **Aviso legal:** úsalo solo en máquinas propias o con autorización expresa (HTB, homelab, laboratorios...). Escanear sistemas sin permiso es ilegal. El autor no se responsabiliza del mal uso.

## Características

- **Fase 1:** descubrimiento TCP completo (`-p- -sS --min-rate 4000`), separando puertos `open` de `filtered` / `open|filtered`.
- **Fase 2:** escaneo `-sVC` solo sobre los puertos abiertos.
- **Fases opcionales:**
  - UDP top 100 puertos.
  - Reescaneo lento (`-T2`) de los filtrados para detectar falsos positivos provocados por `--min-rate`.
  - Scripts NSE `vuln` sobre los abiertos (respuesta por defecto: sí).
  - Detección web: lista las URLs HTTP/HTTPS y sugiere comandos de `whatweb` y `gobuster` / `feroxbuster` listos para copiar (nunca los ejecuta).
- **Barra de progreso** por fase (porcentaje, etapa actual de nmap, tiempo transcurrido y restante) con `--stats-every`.
- **Varios objetivos:** varias IPs separadas por comas o un rango CIDR, con una subcarpeta por IP. Soporta IPv6 (`-6`).
- **Seguro por diseño:** sin `shell=True`, entrada validada con `ipaddress`, nombre de máquina saneado, y `Ctrl+C` cierra nmap y guarda los informes igualmente.
- **Salida por consola con colores** y la duración de cada fase.

## Requisitos

- Linux (probado en Kali / Parrot)
- Python 3 (solo librería estándar, no hace falta `pip install`)
- `nmap` (recomendado 7.9x o posterior, ver [Limitaciones](#limitaciones))
- Privilegios de root (necesarios para `-sS` y `-sU`)

## Uso

```bash
git clone https://github.com/darkstinx/autonmap.git
cd autonmap
sudo python3 autonmap.py
```

Opcionalmente, edita `RUTA_BASE` al principio del script para elegir dónde se guardan los resultados (por ejemplo `"~/htb"`). Por defecto es `"."`.

El script te pide:

1. Nombre de la máquina (p. ej. `Lame`).
2. Objetivo: una IP, varias separadas por comas (`10.10.10.3,10.10.10.4`) o un rango CIDR (`10.10.10.0/28`).
3. Cuatro preguntas s/n para las fases opcionales.

## Salida

```
RUTA_BASE/
└── Lame/
    └── scan_2026-12-16_1210/
        ├── fase1.nmap / fase1.xml
        ├── fase2.nmap / fase2.xml
        ├── udp.nmap / udp.xml          (opcional)
        ├── vuln.nmap / vuln.xml        (opcional)
        ├── resumen.txt                 PUERTO | PROTO | SERVICIO | VERSIÓN + resultados NSE
        ├── informe.md                  informe completo en Markdown
        ├── filtrados.txt               un puerto filtrado por línea + lista separada por comas
        └── puertos_abiertos.txt        puertos abiertos separados por comas
```

Con varias IPs, cada una tiene su propia subcarpeta.

## Limitaciones

- **Solo Linux y root.** No está pensado para Windows.
- nmap agrupa los puertos filtrados en el XML (`<extraports>`). El script los expande, lo que requiere **nmap 7.9x o posterior**; con versiones antiguas `filtrados.txt` puede salir incompleto.
- Si hay más de 200 puertos filtrados, el reescaneo lento pide confirmación (puede tardar horas).
- El porcentaje de la barra puede volver a 0 % cuando nmap cambia de etapa (p. ej. escaneo de servicios → NSE). Es normal: nmap cuenta cada etapa por separado.
- Sin puertos abiertos se saltan la fase 2, vuln y la detección web; UDP y el reescaneo lento se ejecutan igualmente si los activas.

## Licencia

[MIT](LICENSE) © 2026 Ignacio González Domínguez
