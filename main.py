#!/usr/bin/env python3
"""
════════════════════════════════════════════════════════════════════════════════
PUNTO DE ENTRADA — Sistema de Detección de Amenazas Híbridas Multidominio
════════════════════════════════════════════════════════════════════════════════

USO:
    python main.py                              # Escenario por defecto
    python main.py data/scenario_electoral.json  # Escenario personalizado
    python main.py scenario.json --json          # Salida JSON
    python main.py scenario.json -o report.txt   # Guardar en fichero

DESCRIPCIÓN:
    Ejecuta la pipeline completa de análisis sobre un escenario de amenazas
    híbridas y genera un informe de situación para el analista.
════════════════════════════════════════════════════════════════════════════════
"""

import sys
import argparse
from pathlib import Path

from src.engine.orchestrator import HybridThreatAnalyzer, ReportGenerator


def main():
    parser = argparse.ArgumentParser(
        description="Sistema de Detección de Amenazas Híbridas Multidominio"
    )
    parser.add_argument(
        "scenario",
        nargs="?",
        default="data/scenario_electoral.json",
        help="Ruta al fichero JSON del escenario (default: data/scenario_electoral.json)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Generar salida en formato JSON en lugar de texto",
    )
    parser.add_argument(
        "-o", "--output",
        type=str,
        default=None,
        help="Guardar informe en fichero (en lugar de imprimir por consola)",
    )
    args = parser.parse_args()

    # Verificar que el fichero existe
    path = Path(args.scenario)
    if not path.exists():
        print(f"Error: fichero no encontrado: {path}", file=sys.stderr)
        sys.exit(1)

    # Ejecutar análisis
    print(f"Analizando escenario: {path.name}...", file=sys.stderr)
    analyzer = HybridThreatAnalyzer()
    result = analyzer.analyze(str(path))

    # Generar informe
    fmt = "json" if args.json else "text"

    if args.output:
        ReportGenerator.save_report(result, args.output, fmt=fmt)
        print(f"Informe guardado en: {args.output}", file=sys.stderr)
    else:
        if fmt == "json":
            import json
            summary = ReportGenerator.generate_json_summary(result)
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            print(ReportGenerator.generate_text_report(result))


if __name__ == "__main__":
    main()
