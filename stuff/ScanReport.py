#!/usr/bin/env python3
"""
ScanReport - Practica Nmap + Nuclei - Kali Linux (sin interaccion)

Uso:
  sudo python3 ScanReport.py --now       # ejecuta nmap + nuclei (5 plantillas) -> XML -> Groq -> PDF
  sudo python3 ScanReport.py --sin-pdf   # solo genera el XML unificado (nmap + nuclei)

Requisito previo (una sola vez, como usuario normal):
  nuclei -update-templates

Flujo:
  1. Ejecuta los 5 escaneos de nmap y el escaneo rapido de nuclei (5 plantillas).
  2. Unifica todo en un unico XML: ScanReport_MM-DD-YYYY_HH-MM.xml
  3. Envia el XML a Groq y genera el PDF con la respuesta (ScanReport_MM-DD-YYYY_HH-MM.pdf).
     No se genera ningun archivo TXT.
"""

import argparse
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

# ----------------------------- CONFIGURACION -----------------------------
NOMBRE_HERRAMIENTA = "ScanReport"   # <-- nombre de la herramienta (prefijo de los archivos)
TARGETS = ["10.0.205.172"]    # <-- IP(s) fijas del objetivo. Cambialas aqui.

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
MODELOS_GROQ_DEFECTO = [
    "openai/gpt-oss-120b",
    "llama-3.3-70b-versatile",
    "openai/gpt-oss-20b",
]
MAX_REINTENTOS = 4

# Los 5 comandos fijos de nmap
COMANDOS = [
    ("top20",   ["-T4", "--top-ports", "20"],         "Top 20 puertos mas usados"),
    ("rapido",  ["-T4", "-F"],                        "Escaneo rapido (100 puertos)"),
    ("puertos", ["-T4", "-p", "21,22,80,443"],        "Solo puertos 21, 22, 80 y 443"),
    ("so",      ["-T4", "-O", "--top-ports", "20"],   "Deteccion de sistema operativo"),
    ("udp",     ["-T4", "-sU", "--top-ports", "15"],  "Escaneo UDP, top 15 puertos"),
]

# Configuracion rapida de Nuclei (5 plantillas)
NUCLEI_CANTIDAD_PLANTILLAS = 5
NUCLEI_TIMEOUT_EJECUCION = 120   # segundos maximos para el escaneo de nuclei
NUCLEI_EXTRA_ARGS = ["-timeout", "1", "-retries", "0", "-rate-limit", "100",
                     "-no-interactsh", "-duc"]  # -duc: no comprobar actualizaciones

PROMPT = """Analiza este XML combinado de escaneos nmap y nuclei y devuelveme \
unicamente parrafos en espanol explicando lo que has encontrado (puertos \
abiertos, servicios, sistema operativo si aparece, hallazgos de nuclei si \
existen y que significa en terminos sencillos). No uses listas ni tablas ni \
bloques de codigo; escribe solo parrafos separados por una linea en blanco. \
No inventes datos que no esten en el XML.

XML:
"""
# --------------------------------------------------------------------------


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


def pedir_parrafos_a_groq(xml_path, api_key, modelos):
    """Envia el XML a Groq y devuelve los parrafos explicando los hallazgos."""
    xml_texto = Path(xml_path).read_text(encoding="utf-8")
    contenido = PROMPT + xml_texto

    errores = []
    for modelo in modelos:
        try:
            print(f"    [i] Probando modelo: {modelo}", flush=True)
            texto = _llamar_groq(api_key, modelo, contenido)
            if texto:
                return texto, modelo
            raise RuntimeError("Respuesta vacia")
        except Exception as e:
            print(f"[!] Fallo con {modelo}: {e}", flush=True)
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


def texto_a_pdf(texto_ia, pdf_path, modelo_usado="Groq"):
    """Construye el PDF directamente con el texto devuelto por Groq."""
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import (HRFlowable, Paragraph, SimpleDocTemplate,
                                    Spacer, Table, TableStyle)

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
             Paragraph(escape(", ".join(TARGETS)), st_meta_val)],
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


def generar_pdf(xml_path, base):
    api_key = leer_api_key(base)
    if not api_key:
        print("[!] Sin clave de Groq (GROQ_API_KEY en claves.env o entorno). "
              "Se omite el PDF.")
        return
    try:
        import reportlab  # noqa: F401
    except ImportError:
        print("[!] Falta reportlab: sudo apt install python3-reportlab. "
              "Se omite el PDF.")
        return

    modelos = leer_modelos(base)
    print(f"\n[{datetime.now():%m-%d-%Y %H:%M:%S}] Enviando XML a Groq "
          f"(modelos: {', '.join(modelos)})...", flush=True)
    try:
        parrafos, modelo_usado = pedir_parrafos_a_groq(xml_path, api_key, modelos)
        if not parrafos:
            raise RuntimeError("Groq devolvio una respuesta vacia")

        pdf_path = nombre_libre(Path(xml_path).with_suffix(".pdf"))
        texto_a_pdf(parrafos, pdf_path, modelo_usado=modelo_usado)
        dar_al_usuario(pdf_path)
        print(f"[+] PDF guardado:        {pdf_path}")
    except Exception as e:
        print(f"[!] No se pudo generar el PDF: {e}")


# ----------------------------- NMAP + NUCLEI -----------------------------

def buscar_plantillas_nuclei(cantidad):
    """Busca plantillas .yaml en las carpetas habituales de nuclei-templates.

    No usa 'nuclei -tl' porque lista miles de plantillas y, con sudo, puede
    intentar descargar/actualizar y quedarse colgado.
    """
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
            if not carpeta.is_dir():
                continue
            preferida = carpeta / "http" / "technologies"
            origen = preferida if preferida.is_dir() else carpeta
            plantillas = sorted(origen.rglob("*.yaml"))[:cantidad]
            if plantillas:
                return [str(p) for p in plantillas]
    return []


def agregar_nuclei_a_xml(raiz, tmp_dir):
    """Ejecuta nuclei con 5 plantillas e incorpora sus resultados al XML principal."""
    nuclei_elem = ET.SubElement(raiz, "nuclei_resultados", {
        "objetivos": ",".join(TARGETS),
        "cantidad_plantillas": str(NUCLEI_CANTIDAD_PLANTILLAS),
    })

    if shutil.which("nuclei") is None:
        nuclei_elem.set("estado", "no_instalado")
        print("[!] nuclei no esta instalado; se omite este bloque en el XML.")
        return

    plantillas = buscar_plantillas_nuclei(NUCLEI_CANTIDAD_PLANTILLAS)
    if not plantillas:
        nuclei_elem.set("estado", "sin_plantillas")
        print("[!] No se encontraron plantillas de nuclei. "
              "Ejecuta una vez (sin sudo): nuclei -update-templates")
        return

    ET.SubElement(nuclei_elem, "plantillas_seleccionadas").text = "\n".join(plantillas)

    for idx, target in enumerate(TARGETS, start=1):
        objetivo_url = target if "://" in target else f"http://{target}"
        target_jsonl = Path(tmp_dir) / f"nuclei_{idx}.jsonl"

        cmd = ["nuclei", "-u", objetivo_url]
        for p in plantillas:
            cmd += ["-t", p]
        cmd += [*NUCLEI_EXTRA_ARGS, "-jsonl", "-o", str(target_jsonl)]

        print(f"[{datetime.now():%m-%d-%Y %H:%M:%S}] Nuclei ({len(plantillas)} plantillas) sobre {objetivo_url}")
        print("    " + " ".join(cmd), flush=True)

        obj_elem = ET.SubElement(nuclei_elem, "objetivo", {
            "entrada": target,
            "url": objetivo_url,
        })
        try:
            r = subprocess.run(cmd, timeout=NUCLEI_TIMEOUT_EJECUCION)
            obj_elem.set("codigo_salida", str(r.returncode))
            if target_jsonl.is_file():
                lineas = [
                    ln.strip() for ln in target_jsonl.read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                ]
                obj_elem.set("hallazgos", str(len(lineas)))
                for ln in lineas:
                    h_elem = ET.SubElement(obj_elem, "hallazgo")
                    try:
                        data = json.loads(ln)
                        h_elem.set("template_id", str(data.get("template-id", "")))
                        h_elem.set("severidad", str(data.get("info", {}).get("severity", "")))
                        h_elem.set("nombre", str(data.get("info", {}).get("name", "")))
                        h_elem.set("matched_at", str(data.get("matched-at", "")))
                        ET.SubElement(h_elem, "raw_json").text = ln
                    except Exception:
                        ET.SubElement(h_elem, "raw_linea").text = ln
            else:
                obj_elem.set("hallazgos", "0")
        except subprocess.TimeoutExpired:
            obj_elem.set("error", "timeout nuclei")
            print(f"[!] nuclei supero el tiempo limite en {objetivo_url}")
        except Exception as e:
            obj_elem.set("error", str(e))
            print(f"[!] Error ejecutando nuclei en {objetivo_url}: {e}")


def ejecutar_todo(base):
    if shutil.which("nmap") is None:
        sys.exit("nmap no esta instalado: sudo apt install nmap")
    if os.geteuid() != 0:
        sys.exit("-O y -sU necesitan root. Ejecuta con: sudo python3 ScanReport.py")

    crear_carpeta(base)
    ahora = datetime.now()
    raiz = ET.Element("resultados_escaneo", {
        "fecha": ahora.strftime("%m-%d-%Y"),
        "hora": ahora.strftime("%H:%M:%S"),
        "objetivos": ",".join(TARGETS),
    })

    with tempfile.TemporaryDirectory() as tmp:
        for nombre, args, desc in COMANDOS:
            tmp_xml = Path(tmp) / f"{nombre}.xml"
            cmd = ["nmap", *args, "-oX", str(tmp_xml), *TARGETS]
            print(f"[{datetime.now():%m-%d-%Y %H:%M:%S}] {desc}")
            print("    " + " ".join(cmd), flush=True)

            esc = ET.SubElement(raiz, "escaneo", {
                "nombre": nombre, "descripcion": desc, "opciones": " ".join(args),
            })
            r = subprocess.run(cmd)
            if r.returncode != 0 or not tmp_xml.exists():
                esc.set("error", f"nmap fallo (codigo {r.returncode})")
                print(f"[!] nmap fallo (codigo {r.returncode})")
                continue
            try:
                esc.append(ET.parse(tmp_xml).getroot())
            except ET.ParseError:
                esc.set("error", "XML ilegible")

        # Nada de nuclei puede impedir que se genere el XML y el PDF
        try:
            agregar_nuclei_a_xml(raiz, tmp)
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

    if not NO_PDF:
        generar_pdf(xml_path, base)


NO_PDF = False


def main():
    global NO_PDF
    ap = argparse.ArgumentParser(description="ScanReport: escaneos nmap + nuclei automaticos (practica)")
    ap.add_argument("--dir", help="carpeta de salida (por defecto la carpeta ScanReport)")
    ap.add_argument("--sin-pdf", action="store_true",
                    help="solo genera el XML unificado, sin llamar a Groq")
    ap.add_argument("--now", action="store_true", help="ejecuta los escaneos ahora")
    a = ap.parse_args()

    NO_PDF = a.sin_pdf
    ejecutar_todo(base_dir(a.dir))


if __name__ == "__main__":
    main()
