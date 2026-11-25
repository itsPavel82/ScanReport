#!/usr/bin/env python3
"""
ScanReport - Practica Nmap + Nuclei - Kali Linux

Uso:
  sudo python3 ScanReport.py --now       # ejecuta nmap + nuclei contra TARGETS (definidos en el codigo)
  sudo python3 ScanReport.py --graph     # abre la interfaz grafica para indicar los objetivos
  sudo python3 ScanReport.py --sin-pdf   # solo genera el XML unificado (nmap + nuclei)
  python3 ScanReport.py --pdf-de ARCHIVO.xml   # PDF desde un XML ya generado, sin escanear

Formatos de objetivo admitidos (en el codigo o en la GUI):
  IP:     10.0.205.172
  Rango:  10.0.205.1-10.0.205.50    (tambien vale 10.0.205.1-50)
  Red:    10.0.205.0/24
  Varios separados por coma, espacio o salto de linea.

Requisitos previos (una sola vez):
  sudo apt install python3-tk python3-reportlab     # GUI y PDF
  nuclei -update-templates                          # como usuario normal

Flujo:
  1. Ejecuta los 5 escaneos de nmap y despues nuclei (por etiquetas) sobre los puertos abiertos.
  2. Unifica todo en un unico XML: ScanReport_MM-DD-YYYY_HH-MM.xml
  3. Envia el XML a Groq y genera el PDF con la respuesta (ScanReport_MM-DD-YYYY_HH-MM.pdf).
     No se genera ningun archivo TXT.
"""

import argparse
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

# ----------------------------- CONFIGURACION -----------------------------
NOMBRE_HERRAMIENTA = "ScanReport"   # <-- nombre de la herramienta (prefijo de los archivos)
TARGETS = ["10.0.205.172"]    # <-- objetivos para --now: IP, rango (a-b) o red (a/24)

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
MODELOS_GROQ_DEFECTO = [
    "openai/gpt-oss-120b",
    "openai/gpt-oss-20b",
    "llama-3.1-8b-instant",
]
GROQ_MAX_CHARS = 9000            # tamano maximo del resumen enviado (limite free: 8000 tokens/min)
GROQ_MAX_TOKENS_RESPUESTA = 3000
MAX_REINTENTOS = 4

# Los 5 comandos fijos de nmap
COMANDOS = [
    ("top20",   ["-T4", "--top-ports", "20"],         "Top 20 puertos mas usados"),
    ("rapido",  ["-T4", "-F"],                        "Escaneo rapido (100 puertos)"),
    ("puertos", ["-T4", "-p", "21,22,80,443"],        "Solo puertos 21, 22, 80 y 443"),
    ("so",      ["-T4", "-O", "--top-ports", "20"],   "Deteccion de sistema operativo"),
    ("udp",     ["-T4", "-sU", "--top-ports", "15"],  "Escaneo UDP, top 15 puertos"),
]

# Configuracion rapida de Nuclei: plantillas elegidas por etiquetas (deteccion de
# tecnologias, malas configuraciones, exposiciones, credenciales por defecto, ssh/ftp...)
# y lanzadas solo contra los puertos que nmap ha encontrado abiertos.
NUCLEI_TAGS = "tech,detect,misconfig,exposure,default-login,ssh,ftp"
NUCLEI_TIMEOUT_EJECUCION = 180   # segundos base para nuclei (+2 s por destino); si se agota,
                                 # se conservan los hallazgos obtenidos hasta ese momento
NUCLEI_MAX_HOSTS = 1024          # maximo de destinos para nuclei
PUERTOS_WEB = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888}
NUCLEI_EXTRA_ARGS = ["-timeout", "3", "-retries", "0", "-rate-limit", "200", "-c", "50",
                     "-max-host-error", "30", "-no-interactsh",
                     "-duc",   # no comprobar actualizaciones
                     "-nc"]    # sin colores (limpio en la GUI)

PROMPT = """Analiza este resumen de los escaneos nmap y nuclei y devuelveme \
unicamente parrafos en espanol explicando lo que has encontrado (puertos \
abiertos, servicios, sistema operativo si aparece, hallazgos de nuclei si \
existen y que significa en terminos sencillos). No uses listas ni tablas ni \
bloques de codigo; escribe solo parrafos separados por una linea en blanco. \
No inventes datos que no esten en el resumen.

RESUMEN:
"""
# --------------------------------------------------------------------------

BANNER = r"""
                                                                    
                                    .:::                                        
                            -=+*****=-::                                        
                        +***-.         ..                                       
                      **:    -*******************+.                             
                 =**.   :*********+-       .+*********:.                        
              :**=  .=****= +**+.              =***.-+***+:                     
            :**.  -***+:  :**+.                  =**-  .-***+.                  
               :***+:    .**=         .:-         :**=     =***=                
             :***-      .**+       +***:=**+:      :**.      .***=              
           -***:        -**       ...... +*=--      +**         =**+.           
         :***:          -**      -**+      +**      +**           =**+          
          =**+          -**      -*-+:    ****      +**          =**+           
            =**+.       -**:      :=**:+****+      .+*+       .+**+.            
              -***:      **+.      .=**-=*+:       =**      .+**+               
                -+**+.    +**.                    +**:   .=***-  :.             
                   -***+:  +**=                 -**+. .=***=.  =**.             
                      -****+=***+.            =***=+****+.  :**+.               
                          =**********+=--+***********.     ++.                  
                               :++***********++=.    :***:                      
                                              ..-***+=                          
                                      .*******==-      
"""
# --------------------------------------------------------------------------


def mostrar_banner():
    """Muestra el logo en la terminal (en rojo si la terminal admite colores)."""
    arte = BANNER.strip("\n")
    if sys.stdout.isatty():
        arte = f"\033[31m{arte}\033[0m"
    print(arte)
    print()


# ------------------------------ OBJETIVOS ---------------------------------

def _ip(texto):
    try:
        return ipaddress.IPv4Address(texto.strip())
    except ValueError:
        raise ValueError(f"IP no valida: '{texto.strip()}'")


def parsear_entrada(texto):
    """Interpreta una entrada (IP, rango o red).

    Devuelve (lista_de_redes, es_cidr). Un rango se convierte en las redes CIDR
    minimas que lo cubren, porque nmap no acepta 'a.b.c.d-e.f.g.h' completo.
    """
    t = texto.strip()
    if "/" in t:
        try:
            return [ipaddress.IPv4Network(t, strict=False)], True
        except ValueError:
            raise ValueError(f"Red no valida: '{t}'")
    if "-" in t:
        ini, fin = (x.strip() for x in t.split("-", 1))
        a = _ip(ini)
        if fin.isdigit():  # forma corta: 10.0.0.1-50
            fin = ".".join(ini.split(".")[:3] + [fin])
        b = _ip(fin)
        if int(b) < int(a):
            raise ValueError(f"Rango invertido (el inicio es mayor que el fin): '{t}'")
        return list(ipaddress.summarize_address_range(a, b)), False
    return [ipaddress.IPv4Network(f"{_ip(t)}/32")], False


def dividir_entradas(texto):
    """Separa el texto del formulario en entradas individuales."""
    texto = re.sub(r"\s*-\s*", "-", texto)
    texto = re.sub(r"\s*/\s*", "/", texto)
    return [e for e in re.split(r"[,\s;]+", texto) if e]


class Objetivos:
    """Conjunto de objetivos ya validados."""

    def __init__(self, entradas):
        self.texto = []
        self._entradas = []   # (redes, es_cidr)
        for e in entradas:
            redes, cidr = parsear_entrada(e)
            self.texto.append(e.strip())
            self._entradas.append((redes, cidr))
        if not self._entradas:
            raise ValueError("No hay ningun objetivo.")

    @property
    def nmap(self):
        """Argumentos de objetivo para nmap (IPs sueltas o CIDR)."""
        salida = []
        for redes, _ in self._entradas:
            for r in redes:
                salida.append(str(r.network_address) if r.prefixlen == 32 else str(r))
        return salida

    @property
    def total(self):
        n = 0
        for redes, cidr in self._entradas:
            for r in redes:
                n += r.num_addresses
                if cidr and r.prefixlen < 31:
                    n -= 2   # sin direccion de red ni broadcast
        return n

    def hosts(self):
        """Lista de IPs concretas, o None si hay demasiadas para nuclei."""
        if self.total > NUCLEI_MAX_HOSTS:
            return None
        ips = []
        for redes, cidr in self._entradas:
            for r in redes:
                if cidr:
                    ips.extend(str(h) for h in r.hosts())
                else:
                    ips.extend(str(h) for h in r)
        return list(dict.fromkeys(ips))   # sin duplicados, manteniendo orden


# ------------------------------- UTILIDADES -------------------------------

def usuario_real():
    """Usuario dueno del Escritorio (si se usa sudo, el que lo invoco)."""
    nombre = os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    return pwd.getpwnam(nombre)


def base_dir(override=None):
    """Carpeta donde se guardan los XML/PDF: la carpeta ScanReport (la que contiene a stuff)."""
    if override:
        return Path(override)
    aqui = Path(__file__).resolve().parent
    if aqui.name.lower() == "stuff":
        return aqui.parent
    home = Path(usuario_real().pw_dir)
    escritorio = next((home / d for d in ("Escritorio", "Desktop")
                       if (home / d).is_dir()), home / "Desktop")
    for nombre in (NOMBRE_HERRAMIENTA, "scanreport", "Scanreport", "SCANREPORT"):
        if (escritorio / nombre).is_dir():
            return escritorio / nombre
    return escritorio / NOMBRE_HERRAMIENTA


def fecha_y_hora_americana():
    return datetime.now().strftime("%m-%d-%Y_%H-%M")  # MM-DD-YYYY_HH-MM


def dar_al_usuario(*rutas):
    """Si somos root, que los archivos sean del usuario normal."""
    if os.geteuid() == 0:
        for p in rutas:
            try:
                shutil.chown(p, usuario_real().pw_name)
            except Exception:
                pass


def crear_carpeta(ruta):
    ruta.mkdir(parents=True, exist_ok=True)
    dar_al_usuario(ruta, ruta.parent)


def nombre_libre(ruta):
    """Si el archivo ya existe, anade (1), (2), ... antes de la extension."""
    if not ruta.exists():
        return ruta
    n = 1
    while True:
        candidato = ruta.with_name(f"{ruta.stem} ({n}){ruta.suffix}")
        if not candidato.exists():
            return candidato
        n += 1


def ejecutar_comando(cmd, timeout=None):
    """Ejecuta un comando enviando su salida por print() (asi llega a la terminal o a la GUI)."""
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, errors="replace", bufsize=1)
    vencido = threading.Event()

    def matar():
        vencido.set()
        p.kill()

    temporizador = threading.Timer(timeout, matar) if timeout else None
    if temporizador:
        temporizador.start()
    try:
        for linea in p.stdout:
            print(linea, end="", flush=True)
        p.wait()
    finally:
        if temporizador:
            temporizador.cancel()
    if vencido.is_set():
        raise subprocess.TimeoutExpired(cmd, timeout)
    return p.returncode


def comprobar_requisitos():
    if shutil.which("nmap") is None:
        raise RuntimeError("nmap no esta instalado: sudo apt install nmap")
    if os.geteuid() != 0:
        raise RuntimeError("-O y -sU necesitan root. Ejecuta con: sudo python3 ScanReport.py")


# ------------------------------- GROQ + PDF -------------------------------

ARCHIVO_CLAVES = "claves.env"


def leer_claves(base):
    """Lee claves.env (junto al script, en ScanReport o en ScanReport/stuff). Ignora # y vacios."""
    claves = {}
    for carpeta in (Path(__file__).resolve().parent, base, base / "stuff"):
        f = carpeta / ARCHIVO_CLAVES
        if not f.is_file():
            continue
        for linea in f.read_text(encoding="utf-8").splitlines():
            linea = linea.strip()
            if not linea or linea.startswith("#") or "=" not in linea:
                continue
            nombre, valor = linea.split("=", 1)
            valor = valor.strip().strip('"').strip("'")
            if valor and not valor.startswith("PEGA_AQUI"):
                claves.setdefault(nombre.strip(), valor)
        break
    return claves


def leer_api_key(base):
    claves = leer_claves(base)
    return claves.get("GROQ_API_KEY") or os.environ.get("GROQ_API_KEY")


def leer_modelos(base):
    claves = leer_claves(base)
    raw = claves.get("GROQ_MODEL") or os.environ.get("GROQ_MODEL")
    if raw:
        modelos = [m.strip() for m in raw.split(",") if m.strip()]
        if modelos:
            return modelos
    return list(MODELOS_GROQ_DEFECTO)


def _llamar_groq(api_key, modelo, contenido):
    cuerpo = json.dumps({
        "model": modelo,
        "messages": [
            {"role": "user", "content": contenido},
        ],
        "temperature": 0.2,
        "max_completion_tokens": GROQ_MAX_TOKENS_RESPUESTA,
    }).encode("utf-8")

    cabeceras = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "User-Agent": "ScanReport.py",
    }

    for intento in range(MAX_REINTENTOS):
        req = urllib.request.Request(GROQ_URL, data=cuerpo, headers=cabeceras, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                datos = json.loads(resp.read().decode("utf-8"))
            texto = datos["choices"][0]["message"]["content"]
            return (texto or "").strip()
        except urllib.error.HTTPError as e:
            detalle = e.read().decode("utf-8", errors="replace")
            if e.code in (429, 500, 502, 503, 504) and intento < MAX_REINTENTOS - 1:
                espera = min(30, 3 * (2 ** intento))
                print(f"[!] [{modelo}] HTTP {e.code}, reintento en {espera}s...", flush=True)
                time.sleep(espera)
                continue
            raise RuntimeError(f"HTTP {e.code} en {modelo}: {detalle}")
        except Exception as e:
            if intento < MAX_REINTENTOS - 1:
                espera = min(30, 3 * (2 ** intento))
                print(f"[!] [{modelo}] Error de red ({e}), reintento en {espera}s...", flush=True)
                time.sleep(espera)
                continue
            raise


SEVERIDAD_ORDEN = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def resumen_para_groq(xml_path):
    """Condensa el XML unificado en un texto corto (hosts, puertos, SO y hallazgos agrupados)."""
    raiz = ET.parse(xml_path).getroot()
    L = [f"Fecha: {raiz.get('fecha')} {raiz.get('hora')}. Objetivos: {raiz.get('objetivos')}"]

    # ---- nmap: se unifican los 5 escaneos por host
    hosts = {}
    for esc in raiz.findall("escaneo"):
        if esc.get("error"):
            L.append(f"Escaneo '{esc.get('nombre')}' con error: {esc.get('error')}")
        for host in esc.iter("host"):
            ip = next((a.get("addr") for a in host.findall("address")
                       if a.get("addrtype") == "ipv4"), None)
            if not ip:
                continue
            h = hosts.setdefault(ip, {"mac": "", "tcp": {}, "udp": {}, "os": []})
            for a in host.findall("address"):
                if a.get("addrtype") == "mac":
                    h["mac"] = f"{a.get('addr')} ({a.get('vendor', '')})"
            for p in host.iterfind("ports/port"):
                est = p.find("state")
                estado = est.get("state") if est is not None else ""
                if estado not in ("open", "open|filtered"):
                    continue
                srv = p.find("service")
                desc = ""
                if srv is not None:
                    desc = " ".join(x for x in (srv.get("name"), srv.get("product"),
                                                srv.get("version")) if x)
                destino = h["tcp"] if p.get("protocol") == "tcp" else h["udp"]
                destino[int(p.get("portid"))] = (estado, desc)
            for m in host.iterfind("os/osmatch"):
                txt = f"{m.get('name')} ({m.get('accuracy')}%)"
                if txt not in h["os"]:
                    h["os"].append(txt)

    for ip, h in hosts.items():
        L.append(f"\nHost {ip} (activo)" + (f", MAC {h['mac']}" if h["mac"] else ""))
        abiertos = [f"{pt}/{d or '?'}" for pt, (e, d) in sorted(h["tcp"].items()) if e == "open"]
        L.append("Puertos TCP abiertos: " + (", ".join(abiertos) if abiertos else "ninguno"))
        udp = [f"{pt}/{d or '?'} ({e})" for pt, (e, d) in sorted(h["udp"].items())]
        if udp:
            L.append("Puertos UDP abiertos o filtrados (no concluyente): " + ", ".join(udp))
        L.append("Sistema operativo: " + ("; ".join(h["os"][:3]) if h["os"]
                 else "nmap no pudo identificarlo con certeza"))

    # ---- nuclei: hallazgos agrupados por plantilla y destino
    nuclei = raiz.find("nuclei_resultados")
    if nuclei is not None and nuclei.get("estado"):
        L.append(f"\nNuclei no se ejecuto: {nuclei.get('estado')}")
    grupos = {}
    for h in raiz.iter("hallazgo"):
        clave = (h.get("template_id"), h.get("matched_at"))
        g = grupos.setdefault(clave, {"sev": (h.get("severidad") or "info").lower(),
                                      "nombre": h.get("nombre") or h.get("template_id"),
                                      "extra": [], "matchers": [], "desc": "", "cve": ""})
        try:
            d = json.loads(h.findtext("raw_json") or "{}")
        except Exception:
            d = {}
        for e in d.get("extracted-results") or []:
            if e not in g["extra"]:
                g["extra"].append(e)
        if d.get("matcher-name") and d["matcher-name"] not in g["matchers"]:
            g["matchers"].append(d["matcher-name"])
        g["desc"] = g["desc"] or d.get("description", "")
        cve = d.get("cve-id")
        if cve and not g["cve"]:
            g["cve"] = ",".join(cve) if isinstance(cve, list) else str(cve)

    if grupos:
        L.append(f"\nHallazgos de nuclei ({len(grupos)} agrupados):")
    ordenados = sorted(grupos.items(),
                       key=lambda kv: (SEVERIDAD_ORDEN.get(kv[1]["sev"], 5), kv[0][0] or ""))
    for (tid, donde), g in ordenados[:40]:
        linea = f"- [{g['sev']}] {g['nombre']} ({tid}) en {donde}"
        if g["cve"]:
            linea += f" | {g['cve']}"
        if g["extra"]:
            linea += " | detalle: " + "; ".join(g["extra"])[:200]
        if g["matchers"]:
            linea += " | elementos: " + ", ".join(g["matchers"])[:200]
        if g["desc"] and g["sev"] in ("critical", "high", "medium", "low"):
            linea += " | " + " ".join(g["desc"].split())[:160]
        L.append(linea)

    texto = "\n".join(L)
    if len(texto) > GROQ_MAX_CHARS:
        texto = texto[:GROQ_MAX_CHARS] + "\n[resumen truncado por tamano]"
    return texto


def pedir_parrafos_a_groq(xml_path, api_key, modelos):
    """Envia el XML a Groq y devuelve los parrafos explicando los hallazgos."""
    resumen = resumen_para_groq(xml_path)
    contenido = PROMPT + resumen
    print(f"    [i] Resumen para Groq: {len(resumen)} caracteres", flush=True)

    errores = []
    for modelo in modelos:
        try:
            print(f"    [i] Probando modelo: {modelo}", flush=True)
            texto = _llamar_groq(api_key, modelo, contenido)
            if texto:
                return texto, modelo
            raise RuntimeError("Respuesta vacia")
        except Exception as e:
            print(f"[!] Fallo con {modelo}: {str(e)[:200]}", flush=True)
            errores.append(f"{modelo}: {e}")

    raise RuntimeError("Ningun modelo de Groq respondio: " + " | ".join(errores))


def _a_html_reportlab(texto):
    """Escapa XML y soporta **negrita** si Groq la incluye."""
    seguro = escape(texto)
    return re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", seguro)


def _destacar_inicio(parrafo):
    """Pone en negrita la primera frase de cada parrafo para facilitar la lectura."""
    if "**" in parrafo:
        return _a_html_reportlab(parrafo)
    m = re.match(r"^([^.!?]+[.!?])(\s+.*)$", parrafo)
    if m:
        return f"<b>{escape(m.group(1))}</b>{escape(m.group(2))}"
    return escape(parrafo)


def _dibujar_pie(canvas, doc):
    """Dibuja pie de pagina discreto con fecha y numero de pagina."""
    from reportlab.lib.units import cm

    canvas.saveState()
    canvas.setFont("Helvetica", 8.5)
    canvas.setFillColorRGB(0.42, 0.45, 0.50)
    w, _ = doc.pagesize
    canvas.drawString(doc.leftMargin, 1.3 * cm,
                      f"{NOMBRE_HERRAMIENTA} · Informe de escaneo (Nmap + Nuclei) · Generado con Groq")
    canvas.drawRightString(w - doc.rightMargin, 1.3 * cm, f"Pagina {doc.page}")
    canvas.restoreState()


def texto_a_pdf(texto_ia, pdf_path, modelo_usado="Groq", objetivos=None):
    """Construye el PDF directamente con el texto devuelto por Groq."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import (HRFlowable, Paragraph, SimpleDocTemplate,
                                    Spacer, Table, TableStyle)

    objetivos = objetivos or TARGETS

    azul_oscuro = colors.HexColor("#162B4D")
    azul_acento = colors.HexColor("#2563EB")
    fondo_meta = colors.HexColor("#F1F5F9")
    borde_suave = colors.HexColor("#CBD5E1")
    texto_oscuro = colors.HexColor("#1E293B")
    texto_gris = colors.HexColor("#475569")

    base = getSampleStyleSheet()["Normal"]

    st_kicker = ParagraphStyle("k", parent=base, fontName="Helvetica-Bold",
                               fontSize=8.5, textColor=azul_acento, spaceAfter=3)
    st_titulo = ParagraphStyle("t", parent=base, fontName="Helvetica-Bold",
                               fontSize=20, leading=24, textColor=azul_oscuro,
                               spaceAfter=4)
    st_sub = ParagraphStyle("s", parent=base, fontName="Helvetica",
                            fontSize=9.5, textColor=texto_gris, spaceAfter=12)
    st_meta_lbl = ParagraphStyle("ml", parent=base, fontName="Helvetica-Bold",
                                 fontSize=8, textColor=texto_gris, spaceAfter=1)
    st_meta_val = ParagraphStyle("mv", parent=base, fontName="Helvetica-Bold",
                                 fontSize=9.5, textColor=azul_oscuro)
    st_p = ParagraphStyle("p", parent=base, fontName="Helvetica",
                          fontSize=10.5, leading=16, textColor=texto_oscuro,
                          alignment=TA_LEFT, spaceAfter=12)

    doc = SimpleDocTemplate(str(pdf_path), pagesize=A4,
                            leftMargin=2.2 * cm, rightMargin=2.2 * cm,
                            topMargin=2.0 * cm, bottomMargin=2.2 * cm,
                            title=f"{NOMBRE_HERRAMIENTA} - Hallazgos del escaneo",
                            author="ScanReport.py")

    ancho_util = A4[0] - doc.leftMargin - doc.rightMargin
    fecha_str = datetime.now().strftime("%m-%d-%Y %H:%M")

    meta_tabla = Table(
        [[
            [Paragraph("OBJETIVO(S)", st_meta_lbl),
             Paragraph(escape(", ".join(objetivos)), st_meta_val)],
            [Paragraph("FECHA Y HORA", st_meta_lbl),
             Paragraph(escape(fecha_str), st_meta_val)],
            [Paragraph("MODELO IA", st_meta_lbl),
             Paragraph(escape(modelo_usado), st_meta_val)],
        ]],
        colWidths=[ancho_util * 0.28, ancho_util * 0.34, ancho_util * 0.38],
    )
    meta_tabla.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), fondo_meta),
        ("BOX", (0, 0), (-1, -1), 0.75, borde_suave),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, borde_suave),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))

    historia = [
        Paragraph(f"{NOMBRE_HERRAMIENTA.upper()} · ANALISIS DE RED", st_kicker),
        Paragraph("Hallazgos del escaneo", st_titulo),
        Paragraph("Resumen generado automaticamente por Groq.", st_sub),
        meta_tabla,
        Spacer(1, 10),
        HRFlowable(width="100%", thickness=1.0, color=borde_suave),
        Spacer(1, 14),
    ]

    bloques = [b.strip() for b in re.split(r"\n\s*\n", texto_ia.strip()) if b.strip()]
    for bloque in bloques:
        parrafo = " ".join(linea.strip() for linea in bloque.splitlines() if linea.strip())
        historia.append(Paragraph(_destacar_inicio(parrafo), st_p))

    doc.build(historia, onFirstPage=_dibujar_pie, onLaterPages=_dibujar_pie)


def generar_pdf(xml_path, base, objetivos=None):
    """Genera el PDF con Groq. Devuelve la ruta del PDF o None si se omite/falla."""
    api_key = leer_api_key(base)
    if not api_key:
        print("[!] Sin clave de Groq (GROQ_API_KEY en claves.env o entorno). "
              "Se omite el PDF.")
        return None
    try:
        import reportlab  # noqa: F401
    except ImportError:
        print("[!] Falta reportlab: sudo apt install python3-reportlab. "
              "Se omite el PDF.")
        return None

    modelos = leer_modelos(base)
    print(f"\n[{datetime.now():%m-%d-%Y %H:%M:%S}] Enviando XML a Groq "
          f"(modelos: {', '.join(modelos)})...", flush=True)
    try:
        try:
            parrafos, modelo_usado = pedir_parrafos_a_groq(xml_path, api_key, modelos)
        except Exception as e:
            print(f"[!] Groq no respondio ({str(e)[:200]}).\n"
                  f"    Se genera el PDF con el resumen local (sin IA).", flush=True)
            parrafos = "\n\n".join(l for l in resumen_para_groq(xml_path).splitlines()
                                   if l.strip())
            modelo_usado = "Resumen local (sin IA)"

        pdf_path = nombre_libre(Path(xml_path).with_suffix(".pdf"))
        texto_a_pdf(parrafos, pdf_path, modelo_usado=modelo_usado, objetivos=objetivos)
        dar_al_usuario(pdf_path)
        print(f"[+] PDF guardado:        {pdf_path}")
        return pdf_path
    except Exception as e:
        print(f"[!] No se pudo generar el PDF: {e}")
        return None


# ----------------------------- NMAP + NUCLEI -----------------------------

def buscar_carpeta_plantillas():
    """Localiza nuclei-templates (la del usuario normal, ya que con sudo HOME es /root)."""
    candidatos = []
    try:
        candidatos.append(Path(usuario_real().pw_dir))
    except Exception:
        pass
    candidatos += [Path.home(), Path("/root")]

    vistos = set()
    for home in candidatos:
        if home in vistos:
            continue
        vistos.add(home)
        for nombre in ("nuclei-templates", ".local/nuclei-templates"):
            carpeta = home / nombre
            if carpeta.is_dir() and any(carpeta.rglob("*.yaml")):
                return carpeta
    return None


def destinos_nuclei_desde_nmap(raiz):
    """Construye los destinos de nuclei a partir de los puertos TCP abiertos que vio nmap."""
    abiertos = {}   # (ip, puerto) -> (servicio, tunel)
    for host in raiz.iter("host"):
        ip = None
        for a in host.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr")
        if not ip:
            continue
        for p in host.iterfind("ports/port"):
            if p.get("protocol") != "tcp":
                continue
            est = p.find("state")
            if est is None or est.get("state") != "open":
                continue
            srv = p.find("service")
            nombre = (srv.get("name") if srv is not None else "") or ""
            tunel = (srv.get("tunnel") if srv is not None else "") or ""
            abiertos[(ip, int(p.get("portid")))] = (nombre, tunel)

    destinos = []
    for (ip, puerto), (nombre, tunel) in sorted(abiertos.items()):
        if nombre.startswith("http") or puerto in PUERTOS_WEB:
            https = tunel == "ssl" or nombre == "https" or puerto in (443, 8443)
            destinos.append(f"{'https' if https else 'http'}://{ip}:{puerto}")
        else:
            destinos.append(f"{ip}:{puerto}")   # servicios no web (ssh, ftp, ...)
    return destinos


def _aligerar_hallazgo(data):
    """Deja solo los campos utiles de un hallazgo (sin peticion/respuesta, que pesan mucho)."""
    info = data.get("info", {}) or {}
    cls = info.get("classification") or {}

    def corto(v, n):
        return v.strip()[:n] if isinstance(v, str) else v

    slim = {
        "template-id": data.get("template-id", ""),
        "name": info.get("name", ""),
        "severity": info.get("severity", ""),
        "description": corto(info.get("description") or "", 400),
        "remediation": corto(info.get("remediation") or "", 300),
        "cve-id": cls.get("cve-id"),
        "cvss-score": cls.get("cvss-score"),
        "type": data.get("type", ""),
        "matched-at": data.get("matched-at", ""),
        "matcher-name": data.get("matcher-name", ""),
        "extracted-results": [str(x)[:200] for x in (data.get("extracted-results") or [])[:10]],
    }
    return json.dumps({k: v for k, v in slim.items() if v not in ("", None, [])},
                      ensure_ascii=False)


def agregar_nuclei_a_xml(raiz, tmp_dir, objetivos):
    """Ejecuta nuclei contra los puertos abiertos hallados por nmap e incorpora los resultados."""
    nuclei_elem = ET.SubElement(raiz, "nuclei_resultados", {
        "objetivos": ",".join(objetivos.texto),
        "etiquetas": NUCLEI_TAGS,
    })

    if shutil.which("nuclei") is None:
        nuclei_elem.set("estado", "no_instalado")
        print("[!] nuclei no esta instalado; se omite este bloque en el XML.")
        return

    carpeta = buscar_carpeta_plantillas()
    if carpeta is None:
        nuclei_elem.set("estado", "sin_plantillas")
        print("[!] No se encontraron plantillas de nuclei. "
              "Ejecuta una vez (sin sudo): nuclei -update-templates")
        return

    destinos = destinos_nuclei_desde_nmap(raiz)
    if destinos:
        print(f"[i] Nuclei usara {len(destinos)} destino(s) con puertos abiertos segun nmap.")
    else:
        hosts = objetivos.hosts()
        if hosts is None:
            nuclei_elem.set("estado", "demasiados_hosts")
            print(f"[!] Nmap no hallo puertos abiertos y el objetivo tiene {objetivos.total} "
                  f"hosts; se omite nuclei.")
            return
        destinos = [f"http://{h}" for h in hosts]
        print("[i] Nmap no hallo puertos abiertos; nuclei probara http en cada host.")
    destinos = destinos[:NUCLEI_MAX_HOSTS]

    ET.SubElement(nuclei_elem, "plantillas_carpeta").text = str(carpeta)
    lista = Path(tmp_dir) / "nuclei_objetivos.txt"
    lista.write_text("\n".join(destinos) + "\n", encoding="utf-8")
    target_jsonl = Path(tmp_dir) / "nuclei.jsonl"

    cmd = ["nuclei", "-l", str(lista), "-t", str(carpeta), "-tags", NUCLEI_TAGS,
           *NUCLEI_EXTRA_ARGS, "-jsonl", "-o", str(target_jsonl)]
    limite = NUCLEI_TIMEOUT_EJECUCION + 2 * len(destinos)

    print(f"[{datetime.now():%m-%d-%Y %H:%M:%S}] Nuclei (tags: {NUCLEI_TAGS}) "
          f"sobre {len(destinos)} destino(s), maximo {limite}s")
    print("    " + " ".join(cmd), flush=True)

    obj_elem = ET.SubElement(nuclei_elem, "objetivo", {
        "entrada": ",".join(objetivos.texto),
        "destinos": str(len(destinos)),
    })
    ET.SubElement(obj_elem, "lista_destinos").text = "\n".join(destinos)

    try:
        obj_elem.set("codigo_salida", str(ejecutar_comando(cmd, timeout=limite)))
    except subprocess.TimeoutExpired:
        obj_elem.set("error", "timeout nuclei (resultados parciales)")
        print(f"[!] nuclei supero {limite}s; se conservan los hallazgos obtenidos.")
    except Exception as e:
        obj_elem.set("error", str(e))
        print(f"[!] Error ejecutando nuclei: {e}")

    # Se leen los hallazgos siempre, incluso si hubo timeout (nuclei los escribe sobre la marcha)
    lineas = []
    if target_jsonl.is_file():
        lineas = [ln.strip() for ln in target_jsonl.read_text(encoding="utf-8").splitlines()
                  if ln.strip()]
    obj_elem.set("hallazgos", str(len(lineas)))
    print(f"[i] Nuclei: {len(lineas)} hallazgo(s).")
    for ln in lineas:
        h_elem = ET.SubElement(obj_elem, "hallazgo")
        try:
            data = json.loads(ln)
            h_elem.set("template_id", str(data.get("template-id", "")))
            h_elem.set("severidad", str(data.get("info", {}).get("severity", "")))
            h_elem.set("nombre", str(data.get("info", {}).get("name", "")))
            h_elem.set("matched_at", str(data.get("matched-at", "")))
            ET.SubElement(h_elem, "raw_json").text = _aligerar_hallazgo(data)
        except Exception:
            ET.SubElement(h_elem, "raw_linea").text = ln[:500]


def ejecutar_todo(base, entradas, sin_pdf=False):
    """Lanza todos los escaneos sobre 'entradas' (lista de IP / rango / red).

    Devuelve (ruta_xml, ruta_pdf_o_None). Lanza ValueError si un objetivo no es
    valido y RuntimeError si faltan requisitos.
    """
    objetivos = Objetivos(entradas)
    comprobar_requisitos()

    crear_carpeta(base)
    ahora = datetime.now()
    raiz = ET.Element("resultados_escaneo", {
        "fecha": ahora.strftime("%m-%d-%Y"),
        "hora": ahora.strftime("%H:%M:%S"),
        "objetivos": ",".join(objetivos.texto),
    })

    print(f"[i] Objetivos: {', '.join(objetivos.texto)}  "
          f"(nmap: {' '.join(objetivos.nmap)} | {objetivos.total} host(s))", flush=True)

    with tempfile.TemporaryDirectory() as tmp:
        for nombre, args, desc in COMANDOS:
            tmp_xml = Path(tmp) / f"{nombre}.xml"
            cmd = ["nmap", *args, "-oX", str(tmp_xml), *objetivos.nmap]
            print(f"[{datetime.now():%m-%d-%Y %H:%M:%S}] {desc}")
            print("    " + " ".join(cmd), flush=True)

            esc = ET.SubElement(raiz, "escaneo", {
                "nombre": nombre, "descripcion": desc, "opciones": " ".join(args),
            })
            codigo = ejecutar_comando(cmd)
            if codigo != 0 or not tmp_xml.exists():
                esc.set("error", f"nmap fallo (codigo {codigo})")
                print(f"[!] nmap fallo (codigo {codigo})")
                continue
            try:
                esc.append(ET.parse(tmp_xml).getroot())
            except ET.ParseError:
                esc.set("error", "XML ilegible")

        # Nada de nuclei puede impedir que se genere el XML y el PDF
        try:
            agregar_nuclei_a_xml(raiz, tmp, objetivos)
        except Exception as e:
            print(f"[!] Nuclei fallo y se omite: {e}")
            ET.SubElement(raiz, "nuclei_resultados", {
                "estado": "error", "detalle": str(e),
            })

    xml_path = nombre_libre(base / f"{NOMBRE_HERRAMIENTA}_{fecha_y_hora_americana()}.xml")
    ET.indent(raiz)
    ET.ElementTree(raiz).write(xml_path, encoding="utf-8", xml_declaration=True)
    dar_al_usuario(xml_path)
    print(f"\n[+] XML unificado guardado: {xml_path}")

    pdf_path = None
    if not sin_pdf:
        pdf_path = generar_pdf(xml_path, base, objetivos.texto)
    return xml_path, pdf_path


# ---------------------------------- GUI ----------------------------------

class _ColaEscritor:
    """Sustituye a sys.stdout para enviar los print() a la ventana."""

    def __init__(self, cola):
        self.cola = cola

    def write(self, s):
        if s:
            self.cola.put(("log", s))
        return len(s)

    def flush(self):
        pass


def buscar_logo(base):
    """Busca assets/logo1_ScanReport.* junto al script o en la carpeta del proyecto."""
    aqui = Path(__file__).resolve().parent
    for carpeta in (aqui, aqui.parent, Path(base), Path(base) / "stuff"):
        assets = carpeta / "assets"
        if assets.is_dir():
            for f in sorted(assets.iterdir()):
                if f.is_file() and f.stem.lower() == "logo2_scanreport":
                    return f
    return None


def cargar_logo(tk, ruta, alto):
    """Carga el logo escalado a 'alto' px. Usa Pillow si esta; si no, el PNG nativo de Tk."""
    if ruta is None:
        return None
    try:
        from PIL import Image, ImageTk
        img = Image.open(ruta).convert("RGBA")
        ancho = max(1, round(img.width * alto / img.height))
        remuestreo = getattr(Image, "Resampling", Image).LANCZOS
        return ImageTk.PhotoImage(img.resize((ancho, alto), remuestreo))
    except ImportError:
        pass
    except Exception:
        return None
    try:
        foto = tk.PhotoImage(file=str(ruta))
        factor = max(1, round(foto.height() / alto))
        return foto.subsample(factor, factor) if factor > 1 else foto
    except Exception:
        return None


def lanzar_gui(base, sin_pdf=False):
    try:
        import queue
        import tkinter as tk
        from tkinter import messagebox, ttk
    except ImportError:
        sys.exit("Falta tkinter: sudo apt install python3-tk")

    try:
        ventana = tk.Tk()
    except tk.TclError as e:
        sys.exit(f"No se pudo abrir la ventana ({e}).\n"
                 f"Si usas sudo, prueba: sudo -E python3 ScanReport.py --graph")

    # Paleta estilo JavaFX (Modena)
    GRIS_FONDO = "#ececec"
    GRIS_BORDE = "#b9b9b9"
    ACENTO = "#d92927"
    ACENTO_OSCURO = "#b81f1d"
    TEXTO = "#222222"
    ROJO = "#c0392b"
    VERDE = "#1e8449"

    ventana.title(f"{NOMBRE_HERRAMIENTA} - Nmap + Nuclei")
    ventana.geometry("760x640")
    ventana.minsize(640, 540)
    ventana.configure(bg=GRIS_FONDO)

    estilo = ttk.Style(ventana)
    try:
        estilo.theme_use("clam")
    except tk.TclError:
        pass
    estilo.configure("TFrame", background=GRIS_FONDO)
    estilo.configure("TLabelframe", background=GRIS_FONDO, bordercolor=GRIS_BORDE)
    estilo.configure("TLabelframe.Label", background=GRIS_FONDO, foreground=TEXTO,
                     font=("DejaVu Sans", 10, "bold"))
    estilo.configure("TCheckbutton", background=GRIS_FONDO, foreground=TEXTO,
                     font=("DejaVu Sans", 10))
    estilo.configure("Horizontal.TProgressbar", troughcolor="#d5d5d5",
                     background=ACENTO, bordercolor=GRIS_BORDE)

    # ---- Cabecera
    ruta_logo = buscar_logo(base)
    logo = cargar_logo(tk, ruta_logo, 56)
    if logo is None:
        print("[i] Logo no cargado (se busca assets/logo1_ScanReport.png; para otros formatos "
              "instala: sudo apt install python3-pil.imagetk)")

    cab = tk.Frame(ventana, bg="white")   # el logo tiene fondo blanco
    cab.pack(fill="x")
    if logo:
        ventana.logo_img = logo           # evita que el recolector de basura lo borre
        tk.Label(cab, image=logo, bg="white", bd=0).pack(side="left", padx=(16, 6), pady=8)
        try:
            ventana.iconphoto(True, logo)
        except tk.TclError:
            pass
    titulos = tk.Frame(cab, bg="white")
    titulos.pack(side="left", padx=(0 if logo else 18, 0), pady=8)
    tk.Label(titulos, text=NOMBRE_HERRAMIENTA, bg="white", fg=ACENTO,
             font=("DejaVu Sans", 20, "bold")).pack(anchor="w")
    tk.Label(titulos, text="Escaneo de red con Nmap + Nuclei e informe con IA", bg="white",
             fg="#666666", font=("DejaVu Sans", 9)).pack(anchor="w")
    tk.Frame(ventana, bg=GRIS_BORDE, height=1).pack(fill="x")   # linea separadora

    cuerpo = ttk.Frame(ventana, padding=(16, 12))
    cuerpo.pack(fill="both", expand=True)

    # ---- Formulario de objetivos
    marco_obj = ttk.LabelFrame(cuerpo, text="Objetivos", padding=10)
    marco_obj.pack(fill="x")

    tk.Label(marco_obj, bg=GRIS_FONDO, fg="#555555", justify="left", anchor="w",
             font=("DejaVu Sans", 9),
             text="IP: 10.0.0.5     Rango: 10.0.0.1-10.0.0.50     Red: 10.0.0.0/24\n"
                  "Puedes indicar varios separados por coma o en lineas distintas."
             ).pack(fill="x", pady=(0, 6))

    entrada = tk.Text(marco_obj, height=4, font=("DejaVu Sans Mono", 10), relief="solid",
                      bd=1, highlightthickness=1, highlightbackground=GRIS_BORDE,
                      highlightcolor=ACENTO, wrap="word", fg=TEXTO)
    entrada.pack(fill="x")
    entrada.insert("1.0", ", ".join(TARGETS))

    resumen = tk.Label(marco_obj, text="", bg=GRIS_FONDO, anchor="w",
                       font=("DejaVu Sans", 9, "bold"))
    resumen.pack(fill="x", pady=(6, 0))

    var_pdf = tk.BooleanVar(value=not sin_pdf)
    ttk.Checkbutton(cuerpo, text="Generar informe PDF con Groq", variable=var_pdf
                    ).pack(anchor="w", pady=(10, 0))

    # ---- Botones
    fila = ttk.Frame(cuerpo)
    fila.pack(fill="x", pady=10)

    def boton(padre, texto, comando, primario=False):
        return tk.Button(
            padre, text=texto, command=comando, relief="flat", bd=0, cursor="hand2",
            padx=18, pady=7, font=("DejaVu Sans", 10, "bold" if primario else "normal"),
            bg=ACENTO if primario else "#d9d9d9", fg="white" if primario else TEXTO,
            activebackground=ACENTO_OSCURO if primario else "#c8c8c8",
            activeforeground="white" if primario else TEXTO,
            disabledforeground="#eeeeee" if primario else "#888888")

    # ---- Salida
    marco_log = ttk.LabelFrame(cuerpo, text="Salida", padding=6)
    marco_log.pack(fill="both", expand=True)
    log = tk.Text(marco_log, height=12, bg="#fafafa", fg=TEXTO, relief="flat",
                  font=("DejaVu Sans Mono", 9), state="disabled", wrap="word")
    barra = ttk.Scrollbar(marco_log, orient="vertical", command=log.yview)
    log.configure(yscrollcommand=barra.set)
    barra.pack(side="right", fill="y")
    log.pack(side="left", fill="both", expand=True)

    # ---- Barra de estado
    pie = tk.Frame(ventana, bg="#dcdcdc")
    pie.pack(fill="x", side="bottom")
    estado = tk.Label(pie, text="Listo", bg="#dcdcdc", fg=TEXTO, anchor="w",
                      font=("DejaVu Sans", 9))
    estado.pack(side="left", padx=12, pady=4)
    progreso = ttk.Progressbar(pie, mode="indeterminate", length=140)
    progreso.pack(side="right", padx=12, pady=4)
    tk.Label(pie, text=f"Salida: {base}", bg="#dcdcdc", fg="#555555",
             font=("DejaVu Sans", 8)).pack(side="right", padx=8)

    cola = queue.Queue()

    def escribir_log(texto):
        log.configure(state="normal")
        log.insert("end", texto)
        log.see("end")
        log.configure(state="disabled")

    def validar():
        """Devuelve (Objetivos, None) o (None, mensaje_de_error)."""
        entradas = dividir_entradas(entrada.get("1.0", "end"))
        try:
            return Objetivos(entradas), None
        except ValueError as e:
            return None, str(e)

    def actualizar_resumen(_evento=None):
        obj, error = validar()
        if error:
            texto = "" if not dividir_entradas(entrada.get("1.0", "end")) else f"✖ {error}"
            resumen.configure(text=texto or "✖ Indica al menos un objetivo", fg=ROJO)
        else:
            resumen.configure(
                text=f"✔ {len(obj.texto)} entrada(s) · {obj.total} host(s) a escanear", fg=VERDE)

    entrada.bind("<KeyRelease>", actualizar_resumen)

    def trabajador(entradas, con_pdf):
        antiguo = sys.stdout
        sys.stdout = _ColaEscritor(cola)
        try:
            resultado = ejecutar_todo(base, entradas, sin_pdf=not con_pdf)
            cola.put(("fin", resultado))
        except Exception as e:
            cola.put(("error", str(e)))
        finally:
            sys.stdout = antiguo

    def iniciar():
        obj, error = validar()
        if error:
            messagebox.showerror("Objetivo no valido", error)
            return
        try:
            comprobar_requisitos()
        except RuntimeError as e:
            messagebox.showerror("Requisitos", str(e))
            return
        btn_iniciar.configure(state="disabled")
        escribir_log(f"\n=== Nuevo escaneo: {', '.join(obj.texto)} ===\n")
        estado.configure(text="Escaneando...")
        progreso.start(12)
        threading.Thread(target=trabajador, args=(list(obj.texto), var_pdf.get()),
                         daemon=True).start()

    def limpiar():
        entrada.delete("1.0", "end")
        log.configure(state="normal")
        log.delete("1.0", "end")
        log.configure(state="disabled")
        estado.configure(text="Listo")
        actualizar_resumen()

    btn_iniciar = boton(fila, "Iniciar escaneo", iniciar, primario=True)
    btn_iniciar.pack(side="left")
    boton(fila, "Limpiar", limpiar).pack(side="left", padx=8)
    boton(fila, "Salir", ventana.destroy).pack(side="right")

    def sondear():
        try:
            while True:
                tipo, dato = cola.get_nowait()
                if tipo == "log":
                    escribir_log(dato)
                elif tipo == "fin":
                    progreso.stop()
                    btn_iniciar.configure(state="normal")
                    estado.configure(text="Completado")
                    xml_path, pdf_path = dato
                    msg = f"XML: {xml_path}"
                    if pdf_path:
                        msg += f"\nPDF: {pdf_path}"
                    messagebox.showinfo("Escaneo completado", msg)
                elif tipo == "error":
                    progreso.stop()
                    btn_iniciar.configure(state="normal")
                    estado.configure(text="Error")
                    escribir_log(f"[!] {dato}\n")
                    messagebox.showerror("Error", dato)
        except queue.Empty:
            pass
        ventana.after(100, sondear)

    actualizar_resumen()
    sondear()
    ventana.mainloop()


# ---------------------------------- MAIN ----------------------------------

def main():
    ap = argparse.ArgumentParser(description="ScanReport: escaneos nmap + nuclei automaticos (practica)")
    ap.add_argument("--dir", help="carpeta de salida (por defecto la carpeta ScanReport)")
    ap.add_argument("--sin-pdf", action="store_true",
                    help="solo genera el XML unificado, sin llamar a Groq")
    ap.add_argument("--now", action="store_true",
                    help="ejecuta los escaneos ahora contra los TARGETS definidos en el codigo")
    ap.add_argument("--pdf-de", metavar="XML",
                    help="genera el PDF a partir de un XML ya existente, sin volver a escanear")
    ap.add_argument("--graph", action="store_true",
                    help="abre la interfaz grafica para indicar los objetivos (IP, rango o red)")
    a = ap.parse_args()

    base = base_dir(a.dir)

    if a.pdf_de:
        xml = Path(a.pdf_de)
        if not xml.is_file():
            sys.exit(f"No existe el XML: {xml}")
        objetivos = [o for o in (ET.parse(xml).getroot().get("objetivos") or "").split(",") if o]
        generar_pdf(xml, base, objetivos or None)
        return

    mostrar_banner()

    if a.graph:
        lanzar_gui(base, sin_pdf=a.sin_pdf)
        return

    try:
        ejecutar_todo(base, TARGETS, sin_pdf=a.sin_pdf)
    except (ValueError, RuntimeError) as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
