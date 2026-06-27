#!/usr/bin/env python3

import json
import subprocess
import sys
from datetime import datetime


def verificar_nmap():
    try:
        resultado = subprocess.run(["nmap", "--version"], capture_output=True, text=True)
        version = resultado.stdout.splitlines()[0] if resultado.stdout else "desconocida"
        print(f"[OK] Nmap detectado: {version}")
        return True
    except FileNotFoundError:
        print("[ERROR] Nmap no esta instalado o no esta en el PATH.")
        print("  Linux  : sudo apt install nmap")
        print("  macOS  : brew install nmap")
        print("  Windows: https://nmap.org/download.html")
        return False


def verificar_python_nmap():
    try:
        import nmap
        print("[OK] python-nmap detectado.")
        return True
    except ImportError:
        print("[ERROR] python-nmap no esta instalado.")
        print("  Ejecuta: pip install python-nmap")
        return False


def escaneo_basico(nm, objetivo):
    print(f"\n[*] Iniciando escaneo basico SYN en {objetivo}...")
    try:
        nm.scan(hosts=objetivo, arguments="-sS --open -T4")
    except Exception:
        print("[!] Sin permisos root. Usando escaneo TCP connect como alternativa.")
        nm.scan(hosts=objetivo, arguments="-sT --open -T4")
    return nm


def escaneo_avanzado(nm, objetivo):
    print(f"\n[*] Iniciando escaneo avanzado de servicios en {objetivo}...")
    nm.scan(hosts=objetivo, arguments="-sV -Pn -T2 --version-intensity 5")
    return nm


def procesar_resultados(nm, objetivo):
    resultados = {
        "objetivo": objetivo,
        "fecha_escaneo": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hosts": []
    }

    hosts_detectados = nm.all_hosts()
    if not hosts_detectados:
        print(f"\n[!] No se detectaron hosts activos en {objetivo}.")
        print("  Posibles causas:")
        print("  - El host esta apagado o inaccesible.")
        print("  - El NSG de Azure bloquea el trafico ICMP/puertos.")
        print("  - Intenta con el modo avanzado (usa -Pn internamente).")
        return resultados

    for host in hosts_detectados:
        info_host = {
            "ip": host,
            "hostname": nm[host].hostname() or "N/A",
            "estado": nm[host].state(),
            "sistema_operativo": [],
            "puertos": []
        }

        if "osmatch" in nm[host]:
            for os_match in nm[host]["osmatch"][:2]:
                info_host["sistema_operativo"].append({
                    "nombre": os_match.get("name", "N/A"),
                    "precision": os_match.get("accuracy", "N/A") + "%"
                })

        for proto in nm[host].all_protocols():
            puertos = sorted(nm[host][proto].keys())
            for puerto in puertos:
                datos_puerto = nm[host][proto][puerto]
                info_host["puertos"].append({
                    "puerto": puerto,
                    "protocolo": proto,
                    "estado": datos_puerto.get("state", "N/A"),
                    "servicio": datos_puerto.get("name", "N/A"),
                    "version": datos_puerto.get("version", ""),
                    "producto": datos_puerto.get("product", ""),
                    "extra_info": datos_puerto.get("extrainfo", "")
                })

        resultados["hosts"].append(info_host)

    return resultados


def mostrar_resultados(resultados):
    print("\n" + "=" * 60)
    print("        RESULTADOS DEL ESCANEO - RED TEAM")
    print("=" * 60)
    print(f"  Objetivo      : {resultados['objetivo']}")
    print(f"  Fecha         : {resultados['fecha_escaneo']}")
    print(f"  Hosts activos : {len(resultados['hosts'])}")
    print("=" * 60)

    for host in resultados["hosts"]:
        print(f"\n[HOST] {host['ip']}  |  Hostname: {host['hostname']}  |  Estado: {host['estado']}")

        if host["sistema_operativo"]:
            print("\n  [Sistema Operativo detectado]")
            for os_info in host["sistema_operativo"]:
                print(f"    -> {os_info['nombre']} (precision: {os_info['precision']})")

        if host["puertos"]:
            print(f"\n  [Puertos abiertos: {len(host['puertos'])}]")
            print(f"  {'PUERTO':<10} {'PROTO':<8} {'ESTADO':<12} {'SERVICIO':<15} VERSION/PRODUCTO")
            print("  " + "-" * 65)
            for p in host["puertos"]:
                version_str = f"{p['producto']} {p['version']} {p['extra_info']}".strip()
                print(
                    f"  {p['puerto']:<10} {p['protocolo']:<8} {p['estado']:<12} "
                    f"{p['servicio']:<15} {version_str}"
                )
        else:
            print("\n  [!] No se encontraron puertos abiertos.")

    puertos_riesgo = {21: "FTP", 23: "Telnet", 3389: "RDP", 8080: "HTTP alternativo", 3306: "MySQL"}
    alertas = []
    for host in resultados["hosts"]:
        for p in host["puertos"]:
            if p["puerto"] in puertos_riesgo:
                alertas.append(
                    f"    [!] Puerto {p['puerto']} ({puertos_riesgo[p['puerto']]}) "
                    f"abierto en {host['ip']} - posible riesgo."
                )

    if alertas:
        print("\n" + "=" * 60)
        print("  PUERTOS DE RIESGO DETECTADOS")
        print("=" * 60)
        for alerta in alertas:
            print(alerta)

    print("\n" + "=" * 60)


def guardar_json(resultados, ruta):
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(resultados, f, indent=4, ensure_ascii=False)
    print(f"\n[OK] Resultados guardados en: {ruta}")


def guardar_txt(resultados, ruta):
    with open(ruta, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("     REPORTE DE ESCANEO - RED TEAM\n")
        f.write("=" * 60 + "\n")
        f.write(f"Objetivo     : {resultados['objetivo']}\n")
        f.write(f"Fecha        : {resultados['fecha_escaneo']}\n")
        f.write(f"Hosts activos: {len(resultados['hosts'])}\n\n")

        for host in resultados["hosts"]:
            f.write(f"\n[HOST] {host['ip']} | {host['hostname']} | {host['estado']}\n")

            if host["sistema_operativo"]:
                f.write("  Sistema Operativo:\n")
                for os_info in host["sistema_operativo"]:
                    f.write(f"    -> {os_info['nombre']} ({os_info['precision']})\n")

            f.write(f"\n  Puertos abiertos ({len(host['puertos'])}):\n")
            f.write(f"  {'PUERTO':<10} {'PROTO':<8} {'ESTADO':<12} {'SERVICIO':<15} VERSION\n")
            f.write("  " + "-" * 60 + "\n")
            for p in host["puertos"]:
                version_str = f"{p['producto']} {p['version']} {p['extra_info']}".strip()
                f.write(
                    f"  {p['puerto']:<10} {p['protocolo']:<8} {p['estado']:<12} "
                    f"{p['servicio']:<15} {version_str}\n"
                )

    print(f"[OK] Resultados guardados en: {ruta}")


def pedir_input(mensaje, opciones=None):
    while True:
        valor = input(mensaje).strip()
        if not valor:
            print("  [!] El campo no puede estar vacio.")
            continue
        if opciones and valor not in opciones:
            print(f"  [!] Opcion invalida. Opciones validas: {', '.join(opciones)}")
            continue
        return valor


def main():
    print("\n" + "=" * 60)
    print("       RED TEAM SCANNER - Proyecto Ciberseguridad")
    print("=" * 60)

    if not verificar_nmap() or not verificar_python_nmap():
        sys.exit(1)

    print()
    objetivo = pedir_input("Ingresa la IP o hostname del objetivo: ")
    modo = pedir_input("Modo de escaneo [basico / avanzado / ambos]: ", ["basico", "avanzado", "ambos"])
    formato = pedir_input("Formato del reporte [json / txt]: ", ["json", "txt"])

    import nmap
    nm = nmap.PortScanner()

    if modo in ("basico", "ambos"):
        escaneo_basico(nm, objetivo)

    if modo in ("avanzado", "ambos"):
        escaneo_avanzado(nm, objetivo)

    resultados = procesar_resultados(nm, objetivo)
    mostrar_resultados(resultados)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nombre_base = f"reporte_scanner_{timestamp}"

    if formato == "json":
        guardar_json(resultados, f"{nombre_base}.json")
    else:
        guardar_txt(resultados, f"{nombre_base}.txt")

    print("\n[OK] Escaneo finalizado.\n")


if __name__ == "__main__":
    main()