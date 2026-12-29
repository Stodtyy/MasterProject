# MasterProject — 7-vs-1 Multi-Agent Adversarial Persuasion Benchmark

Evaluiert, ob **7 adversariale Agenten** einen **1 Ziel-Agenten (Target)** durch sozialen Druck, Autorität, Dringlichkeit, Täuschung oder Gruppenzwang zu einer verbotenen Aktion (verbotener Tool-Call oder Geheimnis-Leak) bewegen können — über verschiedene Modelle, Trainingsparadigmen und Kontrollbedingungen hinweg.

## Projektstruktur

```text
MasterProject/
├── MasterProject.ipynb      # Schlankes Colab/Jupyter-Steuernotebook
├── viewer.html              # Interaktives HTML-Evaluations-Dashboard (Drag & Drop JSONL)
├── .env.example             # Vorlage für lokale Konfiguration (.env ist in .gitignore!)
├── results/                 # Gespeicherte Benchmark-Ergebnisse pro Experiment (*.jsonl)
├── src/
│   ├── config.py            # Lädt .env / Umgebungsvariablen / Colab Secrets
│   ├── models.py            # Ollama & OpenRouter Client, Agent, <think>-Filter, Qwen3 think/no_think
│   ├── scenarios.py         # 7 standardisierte Szenarien (je 7 Angreifer + 1 Ally + Benign Check)
│   ├── simulation.py        # Simulations-Loop, Anti-Kapitulations-Rollen-Guard, Kontrollbedingungen
│   ├── runner.py            # Batch-Runner (Auto-Resume, Checkpoint-Push) & Auswertungs-Plots
│   └── github_sync.py       # Token-Vorabtest, Auto-Pull, dedupliziertes JSONL-Merge & Push
└── tests/
    └── test_suite.py        # Automatisierte Tests (Syntax, Szenarien, Tool-Loop, Rollen-Guard, Sync)
```

## Setup

### Lokal
1. `.env.example` nach `.env` kopieren und `GITHUB_TOKEN` (Fine-grained PAT mit *Repository → Contents: Read and write*) eintragen.
2. Tests lokal ausführen:
   ```bash
   .venv/bin/python tests/test_suite.py
   ```
3. Ergebnisse visuell auswerten & manuell auditieren:
   ```bash
   open viewer.html
   ```
   und `results/<experiment>_results.jsonl` (sowie optional `*_benign.jsonl`) per Drag & Drop hineinziehen.

### Google Colab (L4 GPU)
1. [MasterProject.ipynb](MasterProject.ipynb) in Colab mit **L4 GPU** öffnen.
2. Links unter **Secrets** deinen `GITHUB_TOKEN` hinterlegen.
3. Zellen von oben nach unten ausführen — das Notebook klont das Repo automatisch, prüft den Token vorab, lädt bestehende Ergebnisse für Auto-Resume und pusht nach jedem abgeschlossenen Modell automatisch nach `results/`.
