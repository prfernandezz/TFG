# TFG: Motor de Inteligencia para Amenazas Híbridas Multidominio

## Detección de riesgos coordinados de ciberseguridad y desinformación en sistemas de misión multidominio mediante operadores temporales

---

## Estructura del proyecto

```
tfg/
├── pyproject.toml              # Configuración del proyecto y pytest
├── requirements.txt            # Dependencias Python
├── README.md                   # Este archivo
│
├── src/
│   ├── __init__.py
│   ├── ontology/               # ← MÓDULO 1 (actual)
│   │   ├── __init__.py
│   │   ├── ontology_builder.py # Construcción de la ontología OWL 2 DL
│   │   └── ontology_loader.py  # Carga y utilidades de la ontología
│   │
│   └── engine/                 # Motor de reglas (módulos siguientes)
│       └── __init__.py
│
├── ontologies/                 # Ontología generada (.owl)
│   └── (se genera al ejecutar el builder)
│
├── tests/
│   ├── __init__.py
│   └── test_ontology.py        # Tests del Módulo 1
│
├── data/                       # Escenarios de entrada (módulos posteriores)
└── output/                     # Informes generados (módulos posteriores)
```

---

## Instalación

```bash
# 1. Crear entorno virtual (recomendado)
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# 2. Instalar dependencias
pip install -r requirements.txt
```

---

## Módulo 1: Ontología del dominio

### Qué hace

Define el modelo formal de conocimiento (ontología OWL 2 DL) del dominio de amenazas híbridas multidominio. Cubre:

- **3 dominios de amenaza**: Ciber, Informativo/Cognitivo, Físico
- **Jerarquía de activos**: tangibles (satélite, web, infraestructura) e intangibles (opinión pública, credibilidad, ventaja decisional)
- **12 tipos de eventos de amenaza**: DDoS, phishing, intrusión, malware, campañas de desinformación, fake news, deepfakes, bots, influencers, sabotaje, intrusión física, protestas
- **Contextos operacionales**: misiones, operaciones coordinadas, narrativas como entidades de primer nivel
- **7 relaciones temporales de Allen**: Before, After, Meets, Overlaps, During, Starts, Equals
- **4 niveles de riesgo**: Low, Medium, High, Critical
- **10 Object Properties** y **12 Data Properties** con semántica formal

### Cómo ejecutarlo

```bash
# Construir la ontología (genera ontologies/hybrid_threat.owl)
python -m src.ontology.ontology_builder

# Ejecutar los tests
pytest tests/test_ontology.py -v
```

### Salida esperada del builder

```
Construyendo ontología de amenazas híbridas multidominio...
Ontología guardada en: .../ontologies/hybrid_threat.owl
Clases definidas: 35+
Object Properties: 10
Data Properties: 12
```

### Tests incluidos

| Categoría | Tests | Qué verifica |
|-----------|-------|-------------|
| Construcción | 3 | Se crea, se guarda, tiene ≥30 clases |
| Dominios | 2 | 3 dominios existen y son exactamente 3 |
| Activos | 4 | Tangibles/intangibles, subtipos, herencia |
| Eventos | 6 | 3 ramas, subtipos ciber/info/físico, herencia |
| Contextos | 3 | Mission, CoordinatedOperation, Narrative |
| Temporal | 3 | 7 relaciones Allen, base class |
| Riesgo | 1 | 4 niveles |
| Object Props | 6 | Domain/range, inversas, funcionalidad |
| Data Props | 5 | Temporales, severidad, criticidad |
| Individuos | 9 | Crear y relacionar instancias del caso de uso |
| SPARQL | 3 | Consultas semánticas sobre el grafo |
| Loader | 2 | Carga y auto-generación |

---

## Módulos siguientes (próximas entregas)

2. Modelos de datos y carga de eventos
3. Motor de relaciones temporales (Allen)
4. Detector de contexto compartido
5. Evaluación de riesgo individual
6. Detector de coordinación
7. Escalado de riesgo por coordinación
8. Evaluación de impacto en misión
9. Inteligencia anticipativa
10. Generador de informes
11. Orquestador principal + escenario
