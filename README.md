# 🛡 Antivirus creo

Antivirus educativo sencillo escrito en Python que combina **detección por firmas** y **análisis heurístico** con una interfaz gráfica (GUI) basada en Tkinter.

<img width="731" height="453" alt="image" src="https://github.com/user-attachments/assets/9c34d536-79b5-4d84-b5fa-ef91eeef0232" />



> ⚠️ **Aviso:** Este proyecto es de carácter educativo. No reemplaza a un antivirus comercial. porque el creador aparte no sabe como detectar mas virus xd 

---

## Características

| Método | Descripción |
|---|---|
| **Firmas (hash MD5)** | Compara el hash del archivo contra una lista de hashes conocidos de malware |
| **Extensiones peligrosas** | Detecta extensiones como `.exe`, `.bat`, `.ps1`, `.vbs`, etc. |
| **Doble extensión** | Detecta trucos como `documento.pdf.exe` |
| **Cadenas sospechosas** | Busca patrones comunes en scripts maliciosos (`powershell -enc`, `base64_decode`, etc.) |
| **Entropía de Shannon** | Alta entropía indica posible archivo cifrado o empaquetado (packers) |

---

## Requisitos

- Python 3.10 o superior
- Tkinter (incluido en la instalación estándar de Python en Windows)

---

## Instalación y uso

```bash
# Clona el repositorio
git clone https://github.com/tu-usuario/pyguard-antivirus.git
cd pyguard-antivirus

# Ejecuta el programa
python main.py
```

---

## Estructura del proyecto

```
pyguard-antivirus/
├── main.py           # Punto de entrada
├── gui.py            # Interfaz gráfica (Tkinter)
├── scanner.py        # Motor de escaneo
├── signatures.json   # Base de datos de firmas y patrones
└── requirements.txt
```

---

## Cómo funciona

### Motor de escaneo (`scanner.py`)

1. **Hash MD5** — calcula el hash del archivo y lo compara contra `signatures.json`.
2. **Extensión** — verifica si la extensión está en la lista de extensiones peligrosas.
3. **Doble extensión** — busca el patrón `nombre.ext_peligrosa.ext_final`.
4. **Cadenas sospechosas** — lee los primeros 64 KB del archivo y busca patrones de texto.
5. **Entropía** — calcula la entropía de Shannon; valores ≥ 7.0 sugieren cifrado/packing.

Cada hallazgo suma a un `severity` (0–3) que determina el estado final:
- `clean` — sin hallazgos
- `suspicious` — severity 1–2
- `threat` — severity 3 (hash conocido)

### Interfaz (`gui.py`)

- Botón **Escanear archivo** — analiza un archivo individual.
- Botón **Escanear carpeta** — recorre recursivamente una carpeta mostrando resultados en tiempo real.
- Botón **Detener** — interrumpe el escaneo en curso.
- Tabla con colores: verde (limpio), amarillo (sospechoso), rojo (amenaza).
- Doble clic en una fila para ver el detalle completo.

---

## Extender la base de firmas

Edita `signatures.json` para agregar:
- **Hashes MD5** conocidos de malware en la lista `hashes`.
- **Cadenas sospechosas** adicionales en `strings_suspicious`.
- **Extensiones** en `extensions_suspicious`.

---

## Licencia

MIT

-nose espero aberte ayudado

<img width="240" height="240" alt="lain-serial-experiments-lain" src="https://github.com/user-attachments/assets/496d5555-046c-4a23-a9d9-61967180bccb" />
