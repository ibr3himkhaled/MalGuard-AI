# Python Script ML Foundation: dataset gate — `DATASET_NOT_FOUND`

**Status:** stopped at the dataset gate — no dataset, no schema, no candidate produced.
**Machine record:** `experiments/python_script_ml_foundation.json`
**Run date:** 2026-10-06

# FINAL_DECISION: DATASET_NOT_FOUND

---

## 1. Objective and final decision

This sprint was intended to establish MalGuard's first **Python-script** malware
detection ML capability: discover a labeled dataset of Python scripts, define a
dedicated static feature schema, extract static features, train one first
candidate, and evaluate it once on a held-out test set.

The sprint's stated first gate is dataset availability. The dataset gate did not
clear: after local discovery and a bounded, targeted search of accessible public
dataset hosts, **no dataset of Python scripts with benign/malicious labels**
could be established under the sprint's hard constraints (Python source content,
benign **and** malicious labels, static-only analysis, accessible data,
reproducible provenance, no fabrication).

**Decision: `DATASET_NOT_FOUND`.** Per the sprint brief, the sprint stops here
and reports the decision with a concise explanation. No metrics were produced,
no model was trained, and no candidate exists.

---

## 2. Criteria the dataset had to satisfy

| # | Criterion | Status of the field |
|---|---|---|
| 1 | Python scripts or clearly identifiable Python source | Abundant (benign corpora) |
| 2 | **Benign and malicious labels** | **Blocking gap** — no accessible corpus combines this label pair with Python source |
| 3 | Enough samples for a train/validation/test experiment | A few thousands minimum |
| 4 | Accessible data (downloadable without proprietary auth) | Required |
| 5 | Reproducible provenance (source URL, digest or stable archive) | Required |
| 6 | No obvious massive duplication/leakage | Required |
| 7 | License/provenance recorded if available | Required |

Python source corpora with labels **are** plentiful — but only for other
label semantics (vulnerability vs. secure, original vs. obfuscated, prompt
injection, backdoor-injection in synthetic code). Corpora carrying
**malicious vs. benign** for Python source specifically are not obtainable in an
accessible, cleanly-provenanced form today.

---

## 3. Repository / local dataset discovery

Checked first, per the brief. Findings:

- `datasets/` contains only `bodmas`, `cic_maldroid`, `contagio_pdf`, `drebin`,
  `ember`, `ember2024`, `powershell`, `sorel` — none is a Python-script corpus.
- `datasets/MANIFEST.json` (the project dataset registry) covers PE/APK/PDF and
  (after the script sprint) PowerShell; no Python script dataset is registered.
- No repo documentation or experiment record refers to a planned or already
  available Python-script dataset (searched `docs/`, `experiments/`,
  `scripts/`).
- Repo grep for Python-script/dataset references surfaced only unrelated
  `python -m ...` command examples.

**Result: no suitable local dataset exists.**

---

## 4. External candidates evaluated (bounded search)

Discovery was bounded to a targeted sweep of Hugging Face (search API over
~40 query variants plus tag-filter and direct-ID probes), GitHub repo search,
Zenodo, and web search. Every plausible candidate was checked against the
criteria above; none passed. The records below are from the public dataset
cards/indexes only — no dataset content was downloaded or executed.

| Candidate | Source | Modality / content | Labels | Verdict |
|---|---|---|---|---|
| `wwe123/Benign_and_malicious_PowerShell_scripts` | Hugging Face | PowerShell `.ps1` scripts | benign/malicious | **Wrong language** (the PowerShell corpus used by the prior sprint) |
| `Er1111c/Malicious_code_classification` | Hugging Face | `text`+`label` rows; sampled rows are PowerShell (downloaders, benign functions) | benign/malicious | **Wrong language** — no language column; content is PowerShell |
| `Hugnd-UIT/ML-Based-Malicious-Package-Detection` (QUT-DV25 / DySec) | Hugging Face | **Dynamic** install traces (syscall, TCP, file-op, opensnoop) of 14,271 PyPI packages | benign/malicious | **Wrong modality** — behavioral traces, not Python source; violates the static-only rule |
| `asure22/python_obfuscated` | Hugging Face | Python functions with original + obfuscated token tables (CodeGAZE/TSOB-style) | no labels | **No labels** (deobfuscation corpus) |
| `ammarnasr/Python-Security-Code-Dataset` | Hugging Face | Python snippets (1,119 train / 336 valid / 144 test) | no label column | **No labels** |
| `wwe123/Exploit-DB-EX` | Hugging Face | multi-language exploit code dump (`data.7z`, 13.5 MB) | malicious-only | **No benign class** |
| `PatoFlamejanteTV/MalwareSource` | Hugging Face | malware source mirror (Fello's repo) | malicious-only, license unknown | **No benign class** |
| `mikosovsky/malware-vxunderground-2024-code-decompiled` | Hugging Face | malware sources + decompiled C pseudocode | malicious-only | **No benign class** / not Python-specific |
| `iosifache/DikeDataset` | GitHub | **PE/OLE** files | benign/malicious | **Wrong modality** — no Python scripts |
| `DataDog/malicious-software-packages-dataset` | GitHub | malicious PyPI/npm packages (password-protected zips) | malicious-only | **No benign class** in-repo |
| `dasfreak/Backstabbers-Knife-Collection` | GitHub | malicious npm/PyPI/RubyGems samples | malicious-only | **No benign class** |
| `Tele-AI-MAIL/MalwareBench` | Hugging Face | LLM attack-prompt benchmark (`.xlsx`) | n/a | **Wrong modality** |
| `suddenlyAstral/python-benign-backdoor-*` family | Hugging Face | synthetic Python tasks with injected backdoor triggers | backdoor-type (not malware) | **Wrong label semantics, synthetic** |
| `lswqzhang/malware_text_detection` | (known corpus) | executables rendered as text | benign/malicious | **Wrong modality** — not Python source |
| Zenodo 20374302 ("Malware Analysis with Large Language Models") | Zenodo | research companion data | n/a | **Not a labeled Python-script corpus** |

Generic Python code corpora (CodeSearchNet, CodeXGLUE, `python_obfuscated`,
various `*-python` mirrors) are benign-only and labeled, at best, for
comprehension tasks — none carries a benign/malicious label.

---

## 5. Approaches deliberately rejected

- **Composite-corpus construction** (e.g., a malicious-only corpus such as
  DataDog's or Backstabber's paired with a separately assembled "benign" batch
  of PyPI sdists) was **not** attempted. Assigning the benign label ourselves
  would create self-made label provenance — the fabrication the brief forbids —
  and duplicate/leakage control for mixed corpora (vendored code, shared
  scaffolding, packaging-structure confounds) is research-grade work that is far
  outside a 30–90 minute foundation sprint.
- **Dynamic/behavioral data** (QUT-DV25) was rejected even though it is both
  labeled and accessible, because the sprint requires static analysis of Python
  scripts and forbids running samples.
- **Lowering the label requirement** (benign-only or malicious-only corpora) was
  rejected because benign/malicious labeling is a hard criterion.

---

## 6. Integrity guarantees during discovery

- No dataset content was downloaded, extracted, executed, imported, or sidecared.
- Only public dataset cards, API indexes, and a few metadata rows from hosted
  dataset viewers were inspected remotely.
- Nothing from this sprint was written below `docs/` and `experiments/`, and no
  production model, schema, artifact, routing path, UI, Docker or CI file was
  touched or evaluated.

---

## 7. Limitations and follow-up options

- The blocking gap is an accessible, labeled corpus of Python **source** with a
  **benign** class. This is a known scarcity in the literature: Python-script
  malware studies typically build private corpora from VirusTotal/VX-Underground
  plus in-house benign sets.
- Concrete next steps for a resumed sprint:
  1. Monitor Hugging Face for a `Benign_and_malicious_*_Python_scripts`-style
     release (the naming pattern of the PowerShell corpus) before re-running
     discovery.
  2. Use a licensed, institutional Python-supply-chain malware set (e.g., an
     OSV/DataDog-style corpus) **only** if the project approves
     composite-corpus construction with strict label provenance, dedup, and
     leakage controls.
  3. Otherwise defer Python-script ML until such a dataset exists.

---

## 8. Final decision

**`DATASET_NOT_FOUND`** — no usable dataset of Python scripts with
benign/malicious labels could be established inside the sprint's constraints.
No schema, features, split, model, or metrics were produced. Production remains
untouched.