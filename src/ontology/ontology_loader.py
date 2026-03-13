"""
════════════════════════════════════════════════════════════════════════════════
ONTOLOGY LOADER — Carga y acceso a la ontología persistida
════════════════════════════════════════════════════════════════════════════════

Este módulo proporciona funciones para cargar una ontología previamente
construida y acceder a sus clases y propiedades de forma conveniente.

Separa la "construcción" (build) de la "carga" (load) siguiendo el
principio de responsabilidad única: el builder se usa una vez para
generar el .owl, y el loader se usa en runtime para trabajar con ella.
════════════════════════════════════════════════════════════════════════════════
"""

import owlready2
from pathlib import Path
from owlready2 import get_ontology, default_world

from .ontology_builder import ONTOLOGY_IRI, DEFAULT_OWL_PATH, build_ontology


def load_ontology(owl_path: str = None) -> "owlready2.namespace.Ontology":
    """
    Carga la ontología desde un fichero .owl existente.

    Si el fichero no existe, construye la ontología primero (útil para
    primera ejecución o entornos CI/CD donde no se versiona el .owl).

    Parameters
    ----------
    owl_path : str, optional
        Ruta al fichero .owl. Si None, usa DEFAULT_OWL_PATH.

    Returns
    -------
    owlready2.namespace.Ontology
        La ontología cargada y lista para uso.
    """
    if owl_path is None:
        owl_path = str(DEFAULT_OWL_PATH)

    owl_file = Path(owl_path)

    if not owl_file.exists():
        # Primera ejecución: construir y guardar
        return build_ontology(save_path=owl_path)

    # Cargar ontología existente
    onto = get_ontology(f"file://{owl_file.resolve()}").load()
    return onto


def get_class_hierarchy(onto) -> dict:
    """
    Devuelve la jerarquía completa de clases como diccionario anidado.

    Útil para depuración, documentación automática e informes.
    Cada clave es el nombre de la clase y el valor es un dict con
    sus subclases.

    Returns
    -------
    dict
        Jerarquía {nombre_clase: {subclase: {...}, ...}}
    """
    def _build_tree(cls):
        children = {}
        for sub in cls.subclasses():
            children[sub.name] = _build_tree(sub)
        return children

    from owlready2 import Thing
    tree = {}
    # Solo clases raíz (hijas directas de Thing) definidas en la ontología
    for cls in onto.classes():
        if Thing in cls.is_a and cls.namespace == onto:
            tree[cls.name] = _build_tree(cls)
    return tree


def print_ontology_summary(onto):
    """
    Imprime un resumen legible de la ontología en consola.
    Diseñado para validación rápida durante el desarrollo.
    """
    print(f"\n{'═' * 60}")
    print(f"  ONTOLOGÍA: {onto.base_iri}")
    print(f"{'═' * 60}")

    classes = list(onto.classes())
    obj_props = list(onto.object_properties())
    data_props = list(onto.data_properties())

    print(f"\n  Clases:            {len(classes)}")
    print(f"  Object Properties: {len(obj_props)}")
    print(f"  Data Properties:   {len(data_props)}")

    print(f"\n{'─' * 60}")
    print("  JERARQUÍA DE CLASES:")
    print(f"{'─' * 60}")

    hierarchy = get_class_hierarchy(onto)
    _print_tree(hierarchy, indent=2)

    print(f"\n{'─' * 60}")
    print("  OBJECT PROPERTIES:")
    print(f"{'─' * 60}")
    for prop in sorted(obj_props, key=lambda p: p.name):
        domain = [c.name for c in prop.domain] if prop.domain else ["?"]
        range_ = [c.name for c in prop.range] if prop.range else ["?"]
        print(f"    {prop.name}: {', '.join(domain)} → {', '.join(range_)}")

    print(f"\n{'─' * 60}")
    print("  DATA PROPERTIES:")
    print(f"{'─' * 60}")
    for prop in sorted(data_props, key=lambda p: p.name):
        domain = [c.name for c in prop.domain] if prop.domain else ["?"]
        range_ = [str(r) for r in prop.range] if prop.range else ["?"]
        print(f"    {prop.name}: {', '.join(domain)} → {', '.join(range_)}")

    print(f"\n{'═' * 60}\n")


def _print_tree(tree: dict, indent: int = 0):
    """Imprime un árbol de forma recursiva con indentación."""
    for name, children in sorted(tree.items()):
        prefix = "  " * indent + "├── " if indent > 0 else "  "
        print(f"{prefix}{name}")
        if children:
            _print_tree(children, indent + 1)
