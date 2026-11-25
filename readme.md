<p align="center">
  <img src="assets/logo1_ScanReport.png" alt="ScanReport" width="180">
</p>

<h1 align="center">ScanReport</h1>

<p align="center">
  Escanea una red con <b>Nmap</b> y <b>Nuclei</b> y obtiene un informe en <b>PDF</b> explicado en español con IA (Groq).
</p>

---

## ¿Qué hace?

1. Lanza **5 escaneos de Nmap** (top 20 puertos, rápido, puertos 21/22/80/443, sistema operativo y UDP).
2. Pasa **Nuclei** solo sobre los puertos que Nmap encontró abiertos.
3. Junta todo en **un único XML**.
4. Envía un resumen a **Groq** y genera **un único PDF** con los hallazgos en lenguaje sencillo.

```mermaid
flowchart LR
    A["🎯 Objetivo<br/>IP · rango · red"] --> B["🔎 Nmap<br/>5 escaneos"]
    B --> C["☢️ Nuclei<br/>puertos abiertos"]
    C --> D["📄 XML unificado"]
    D --> E["🧠 Groq<br/>resumen con IA"]
    E --> F["📕 Informe PDF"]
```

## Interfaz

<p align="center">
  <img src="assets/fotoInerfaz.png" alt="Interfaz de ScanReport" width="650">
</p>

## Instalación

Pensado para **Kali Linux** (Python 3.9 o superior).

```bash
# Herramientas y dependencias de Python
sudo apt update
sudo apt install nmap nuclei python3-tk python3-reportlab python3-pil.imagetk

# Plantillas de Nuclei (ejecútalo UNA vez, como usuario normal, sin sudo)
nuclei -update-templates
```

> `python3-tk` es para la interfaz gráfica, `python3-reportlab` para el PDF y `python3-pil.imagetk` solo para mostrar el logo en otros formatos distintos de PNG.

## Configurar la clave de Groq (`claves.env`)

El informe con IA necesita una clave gratuita de [console.groq.com](https://console.groq.com/keys).
Crea un archivo **`stuff/claves.env`** (en la misma carpeta que `ScanReport.py`) con este contenido:

```env
GROQ_API_KEY=pega_aqui_tu_clave
# Opcional: modelos a probar, en orden
# GROQ_MODEL=openai/gpt-oss-120b,openai/gpt-oss-20b
```

> ⚠️ **No subas nunca `claves.env` a GitHub.** Contiene tu clave privada. Añádelo al `.gitignore`:
> ```bash
> echo -e "claves.env\n*.xml\n*.pdf" >> .gitignore   # desde la raíz del proyecto
> ```
> Si por error se llegó a subir, **revoca la clave y crea otra** en Groq: borrar el archivo después no la elimina del historial.

Sin clave, el script funciona igualmente pero omite el PDF.

## Uso

Los escaneos con `-O` y `-sU` necesitan root.

```bash
sudo python3 stuff/ScanReport.py --graph     # interfaz gráfica: tú eliges los objetivos
sudo python3 stuff/ScanReport.py --now       # usa los TARGETS definidos dentro del código
```

| Opción | Qué hace |
|---|---|
| `--graph` | Abre la interfaz gráfica |
| `--now` | Escanea los `TARGETS` del código |
| `--sin-pdf` | Solo genera el XML, sin llamar a Groq |
| `--pdf-de ARCHIVO.xml` | Crea el PDF desde un XML ya existente, sin escanear |
| `--dir RUTA` | Carpeta donde guardar los resultados |

**Formatos de objetivo** (en la interfaz o en `TARGETS`):

| Tipo | Ejemplo |
|---|---|
| IP | `192.168.1.10` |
| Rango | `192.168.1.1-192.168.1.50` (o `192.168.1.1-50`) |
| Red | `192.168.1.0/24` |

Se pueden poner varios separados por coma o en líneas distintas.

## Resultados

Cada ejecución crea dos archivos con el mismo nombre en la carpeta raíz del proyecto (`ScanReport/`):

```
ScanReport_MM-DD-YYYY_HH-MM.xml
ScanReport_MM-DD-YYYY_HH-MM.pdf
```

Si Groq falla (límite de tokens, sin red…), el PDF se genera igualmente con un resumen local sin IA.

## Estructura

```
ScanReport/
├── stuff/
│   ├── ScanReport.py
│   └── claves.env        ← lo creas tú, NO se sube
├── assets/
│   ├── logo1_ScanReport.png
│   └── fotoInerfaz.png
├── ScanReport_<fecha>.xml   ← resultados (se generan al escanear)
└── ScanReport_<fecha>.pdf
```

## ⚖️ Aviso legal

Usa esta herramienta **solo en redes y equipos que sean tuyos o para los que tengas autorización expresa**. Escanear sistemas ajenos sin permiso puede ser ilegal.