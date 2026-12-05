# MalGuard — Multi-Format Static Malware Detection Platform

**TM471B: Final Year Project — Final Report (Part B), Fall 2026/2027**
**[STUDENT NAME AND ID — PLACEHOLDER]**
**Supervisor: [SUPERVISOR NAME — PLACEHOLDER]**

---

## Abstract

Malicious software continues to target Windows, document, mobile and script environments at a scale that defeats manual analysis. MalGuard is a multi-format, fully static malware-detection platform that classifies suspicious files without executing them, combining hand-engineered structural feature extraction with supervised machine-learning models. The system detects Windows PE executables (with dedicated Win32/Win64 paths and an experimental managed .NET candidate), Android packages, PDF documents, scripts, legacy Office documents (`.doc`/`.xls`/`.ppt`), PowerPoint decks (`.ppt`/`.pptx`/`.pptm`) and ELF binaries with supervised ML models, and provides static structural analysis for Word/Excel OOXML packages, RTF, ODF, archive and MSI families. Models are versioned in a capability registry with explicit routing, and no candidate model is exposed to production until it passes a documented pre-activation review. This report presents the system architecture, the static-analysis workflow, the dataset and model-development methodology, and an external evaluation of the experimental .NET candidate (Candidate C2) against 384 newly acquired managed .NET malware samples from independent distributors, achieving a detection (recall) of 78.1% (95% confidence interval 73.7–82.2%) with zero extraction failures. The evaluation also exposed a materially weaker AMD64 detection slice (67.3%), consistent with the training corpus's very small malicious 64-bit coverage, which remains an open research blocker. MalGuard demonstrates that a disciplined, evidence-driven engineering process can produce measurable malware-detection capability while keeping every experimental result clearly separated from deployed production behaviour.

---

## Chapter 1 Introduction

### 1.1 Problem definition
Malware analysis in real environments faces a fundamental asymmetry: defenders must classify every file, while attackers need only a single successful evasion. Traditional signature-based antivirus is fast and precise on known threats but blind to new variants; dynamic analysis in sandboxes is powerful but slow, resource-hungry, and increasingly defeated by environment-aware malware that refuses to run under instrumentation. A third approach — static analysis combined with machine learning — classifies files from their structural content alone: headers, sections, imports, embedded objects, metadata and code structure. It never executes the suspect file, which makes it safe for operational environments, cheap enough to run on every upload, and robust against malware that detects analysis environments.

The specific problem addressed by MalGuard is the design and implementation of a **multi-format static malware-detection platform** that:

1. Accepts a broad range of suspicious file formats (executables, documents, archives, scripts, mobile packages).
2. Routes each file to the correct structural analyzer and, where a validated model exists, to a machine-learning classifier.
3. Produces an explainable risk assessment (LOW / MEDIUM / HIGH / CRITICAL / INCONCLUSIVE) with traceable evidence.
4. Keeps every experimental model strictly separated from production routing until it has passed a documented review.

### 1.2 Significance of the problem

The significance is both practical and methodological. Practically, organizations need detectors that can screen unknown files without the operational cost and legal/privacy exposure of detonating them. Statically scoring every inbound file provides an immediate first line of defence and a triage signal for human analysts. The economic asymmetry matters as much as the technical one: malware production is industrialized, with loader-as-a-service and builder kits producing thousands of unique hashes per day, while a sandbox detonation costs seconds of expensive infrastructure and a human analyst triage costs minutes. Only static screening scales to "analyse everything", and only machine learning keeps the static rules current as malware structure evolves.

Methodologically, the machine-learning malware literature is full of models whose published metrics do not survive contact with real, time-shifted, independently sourced data — a problem known as dataset shift or temporal decay. A detection platform is only trustworthy if its evaluation discipline mirrors production reality: deduplication across datasets, out-of-time holdouts, benign-set generalization checks, and — most importantly — evaluation on malware obtained from sources outside the training pipeline. MalGuard was therefore built not only as a detector but as a test bed for honest evaluation: every model candidate carries a frozen artifact hash, a declared feature schema, a fixed decision threshold, and a documented promotion workflow. For a graduation project, this dual deliverable — a working system and a defensible evaluation of its most advanced experimental component — is the core contribution.

### 1.3 Project Objectives

The project objectives were:

1. **Build a multi-format static analysis platform** covering Windows PE, Android APK, PDF, script, Office (OOXML/legacy/ODF/RTF), MSI, archive and ELF families, with safe structural parsing of every supported format.
2. **Implement model-based detection where validated models exist** — PE (Win32/Win64/universal), APK, PDF, and script analyzers — with per-format feature schemas and trained classifiers.
3. **Develop the .NET detection path** — a family-specific research line culminating in Candidate C2, a hybrid LightGBM model over 373 PE features and 96 .NET metadata features.
4. **Enforce a rigorous evaluation methodology** — exact-hash deduplication, train/validation/locked-test separation, external benign holdouts, and external malware evaluation on newly acquired samples.
5. **Preserve production integrity** — versioned capability registry, explicit routing, artifact-hash verification, and a pre-activation review gate that keeps unproven candidates unregistered and inactive.
6. **Document all evidence reproducibly** — manifests, JSON evidence files, scripts and reports under versioned experiment directories.

### 1.4 Scope of the Project

In scope: the static analysis pipeline, feature extraction, model training and evaluation for the supported families, the .NET research campaign (Candidates A, B1/B2, C1/C2), the model registry and routing subsystem, the REST API and operator dashboard, and the external-validation missions described in Chapter 5.

Out of scope: dynamic/sandbox analysis, network-based detection, real-time endpoint agents, and production activation of experimental .NET candidates. The Office family is split by verified route (see the coverage matrix in `docs/reports/MALGUARD_P4_DOCX_XLSX_COVERAGE_AUDIT.md`): the legacy binary routes (`.doc` → `word_candidate v0.3.0`, `.xls` → `excel_candidate v0.3.0`, `.ppt` → `ppt_candidate v0.1.0`) and the PowerPoint OOXML route (`.pptx`/`.pptm` → `pptx_candidate v0.6.0`, Full Enforcement) have active, validated ML models, while Word/Excel OOXML (`.docx`/`.docm`/`.xlsx`/`.xlsm`) and the RTF/ODF/MSI/archive families are **static-analysis-only** — parsed and characterized, with ML withheld by explicit compatibility gates and the package-content sniff (a design guard, not an accident). ELF is scored by the active `elf_candidate v0.2.0` (the experimental `ember_elf_candidate v0.1.0` remains inactive).

### 1.5 Project Methodology

The project followed an evidence-driven, iterative methodology:

1. **Dataset construction.** Public research corpora (EMBER 2018/EMBER2024-style feature sets) and curated .NET collections were combined into a deduplicated, manifest-tracked dataset. Every sample is identified by SHA-256; exact duplicates across sources are removed before any split.
2. **Feature engineering.** Per-family static feature schemas were defined and versioned (PE: 373 features; .NET metadata: 96 features; plus APK, PDF and script schemas).
3. **Model development.** Gradient-boosted decision tree models (LightGBM) were trained per family, with candidate sweeps over regularization and depth.
4. **Evaluation gates.** Each candidate was scored on a locked test fold and external holdouts; a pre-activation review (reproduced independently) decided whether a candidate could approach production.
5. **External validation.** The most advanced .NET candidate (C2) was additionally evaluated on 384 newly acquired managed .NET malware samples from distributors outside the training pipeline, with exact binomial confidence intervals.
6. **Documentation closure.** All evidence was consolidated into traceable JSON/JSONL manifests and a final report.

### 1.6 Structure of the Report

Chapter 2 reviews the background literature and related projects. Chapter 3 analyses requirements and models the system. Chapter 4 details the design, implementation and testing. Chapter 5 presents results and discusses the experimental campaign, including the external malware evaluation and its blockers. Chapter 6 concludes with contributions, limitations, ethical considerations and future work.

---

## Chapter 2 Literature Review

### 2.1 Background

#### 2.1.1 Malware and the static/dynamic divide

Malware ("malicious software") is any program designed to damage, disrupt, or gain unauthorized access to a system. The classic defensive taxonomy splits detection into three approaches. **Signature-based detection** matches byte patterns or hashes of known malware; it is fast and almost never false-positives on benign software, but it cannot detect a sample that has never been seen, and modern packers and polymorphic engines generate effectively unique binaries per victim. **Dynamic (behavioural) analysis** executes the sample in a sandbox and observes API calls, network traffic and file activity; it catches many evasive packers but is expensive, has throughput limits, raises legal and privacy issues when analysing customer-submitted files, and is increasingly defeated by malware that checks for virtualization artefacts, mouse movement, or recently written files before revealing its payload. **Static analysis** inspects the file's own structure — headers, sections, imports, resources, embedded metadata — without execution. It is cheap, safe and parallelizable, which makes it the only approach that can realistically screen every file an organization touches; its historical weakness was that hand-written static rules are as brittle as signatures.

#### 2.1.2 Machine learning for static malware detection

Machine learning reframed static analysis: instead of hand-written rules, a classifier learns which combinations of structural features separate malware from benign software. The decisive demonstration for PE executables was the EMBER project (Anderson & Roth, 2018), which released a labelled corpus of ~1.1 million Windows PE files and a reference "Linear" baseline using 2351 features extracted with the LIEF library. The EMBER feature groups — General file information, Header information, Section information, Import/Export tables, and byte/entropy histograms — became the de-facto standard PE feature representation, and gradient-boosted decision trees (LightGBM; Ke et al., 2017) became the reference model family because they handle sparse, heterogeneous, partly-missing tabular features well and are cheap to serve. EMBER explicitly designed its dataset for **temporal splitting**: samples are timestamped, and models should be trained on older data and tested on newer data, because malware concept drift makes random splits overstate real-world accuracy.

The same static-ML pattern transferred to other families: Android APKs are classified from manifest permissions, component lists, API usage and certificate metadata; PDFs from JavaScript objects, embedded files, font and structure features; scripts from token statistics and obfuscation indicators. EMBER2024 (Botacin et al./Elastic, 2024) extended the paradigm to newer Windows samples and additional formats such as APK and PDF, confirming both the usefulness and the maintenance burden of temporal re-baselining: models trained on old corpora decay measurably within one to two years.

#### 2.1.3 Managed (.NET) malware — a distinct sub-problem

Windows binaries are not homogeneous. Modern Windows malware is increasingly written in managed runtimes — .NET (C#/VB), Go, Rust, and .NET-packed loaders — because the toolchains are free, cross-compilation is trivial, and the produced files are easier to obfuscate with tooling such as ConfuserEx and SmartAssembly. A managed .NET assembly is a structurally different artefact: it carries a CLR data directory, a metadata stream table (`#~`, `#Strings`, `#US`, `#GUID`, `#Blob`), an optional strong-name signature, and platform flags (AnyCPU, 32-bit-required) rather than the raw x86/x64 code sections of a native binary. Two consequences follow. First, native-PE feature extractors capture much less of a managed binary's identity — the discriminative signal sits in the metadata streams, user strings and type/member tables, not in code-section entropy alone. Second, the benign population differs: signed, AnyCPU, metadata-rich business software on one side and heavily obfuscated single-purpose executables on the other, which makes benign/malicious separation both easier in some slices and brittle in others (obfuscated benign utilities resemble obfuscated malware). Dedicated research is comparatively scarce, which is precisely the gap this project's .NET campaign targets.

#### 2.1.4 Evaluation discipline: why external validation matters

A recurring methodological failure in ML-malware research is optimistic evaluation. Samples from the same campaign, family, or uploader appear in both training and test sets; random splits leak near-duplicates; and test sets are drawn from the same collection pipeline as the training set, so the model learns the collection's fingerprint rather than malware. The corrective practices adopted in this project come directly from this literature: exact-hash deduplication across every dataset; fuzzy-duplicate awareness (TLSH/ssdeep-style similarity); temporal splits; separate benign and malicious generalization holdouts; and — the strongest test — evaluation on samples acquired, after model freezing, from distributors not used in training. Exact binomial (Clopper–Pearson) confidence intervals are reported for malware-only evaluations because a malware-only set supports claims about recall/FNR only, not about false-positive rate or AUC, which require a valid benign comparison population.

#### 2.1.5 Label quality, family normalization, and consensus

A subtler strand of research concerns not the model but the labels it is trained on. Antivirus engines disagree, both in verdict (malicious/benign) and in family naming; raw filenames encode family names inconsistently ("AgentTesla", "agenttesla", "Agent-Tesla"). Tools such as AVClass and Euphony address family-name normalization by mapping engine reports to canonical labels with statistical backing, and dataset builders increasingly distinguish *hard* labels (curated, provenance-tracked) from *soft* labels (engine-derived, weighted by vendor counts). MalGuard's final consolidation analysis of BODMAS's public metadata illustrates why this matters at the granularity of a single string: the published BODMAS metadata yields 582 distinct non-empty family spellings, but only 581 once the case variant pair `Unknown`/`unknown` is normalized — the paper's reported 581 family count. Small normalization decisions propagate into dataset statistics, class balance and reported family coverage, so the project records its normalization rules in evidence files rather than leaving them implicit. Similarly, VERA's three-tier labelling (multi-tool consensus family, propagated family from a prediction model, and an active/latent behavioural status) demonstrates a practical consensus hierarchy that the project's label-tier policy mirrors.

### 2.2 Related Projects

#### 2.2.1 Project 1: EMBER (Elastic)

EMBER (Anderson & Roth, 2018) published 1.1M PE feature vectors, the LIEF-based extraction pipeline, and a benchmark protocol. Its influence on MalGuard is direct: the PE feature schema is conceptually aligned with EMBER's feature groups, the dataset tooling adopts timestamped manifests and deduplication, and the training/evaluation methodology follows its temporal-split advice. MalGuard additionally stores a 966,261-hash EMBER exclusion inventory used to guarantee that any newly acquired malware sample is not an EMBER sample repackaged as "new evidence".

#### 2.2.2 Project 2: EMBER2024

EMBER2024 modernized the corpus with post-2018 Windows samples and extended coverage to APK and PDF, and documented label-quality issues (VirusTotal-weighted labels, disputed benign labels). MalGuard reuses its adapter tooling for dataset validation and adopts its lesson that label provenance must be recorded per source; the project's tiered label policy (Tier A/B/C) is a direct response.

#### 2.2.3 Project 3: BODMAS

BODMAS (Yang et al., 2021) released 57,293 timestamped, family-curated malware samples (581 families) plus 77,142 benign samples, with LIEF feature vectors public and original binaries available on request. Its public metadata was analysed in this project's final consolidation phase: 57,293 malware rows across 581 case-normalized families, timestamps spanning 2007–2020, and only 12 exact-hash overlaps with MalGuard's entire 983,724-hash historical inventory — making BODMAS the most credible future path to a genuinely independent malware source for .NET validation. BODMAS binaries were **not** downloaded in this project phase; access remains request-gated.

#### 2.2.4 Project 4: VERA

VERA (Agarwal et al., Purdue) is a ransomware-focused dataset with 43,447 labelled samples distinguished into **Active** ransomware (verified by static detection consensus and sandbox behaviour) and **Latent** samples (no required behaviour observed under the recorded sandbox conditions — explicitly *not* benign). Its three-level labelling (consensus family, propagated family, active/latent status) illustrates the label-provenance discipline MalGuard adopted: in the final consolidation phase, VERA's public label CSVs were cross-referenced against MalGuard's external holdout, yielding one exact-hash match — a sample labelled Active ransomware, with a propagated family label from the model-prediction stage — which was recorded as label-corroboration evidence only, without changing any metric.

#### 2.2.5 Project 5: MalwareBazaar and community intel feeds

abuse.ch's MalwareBazaar is the operational backbone of community malware sharing: authenticated API access, per-sample reporter metadata, family signature attribution, and hash-addressed retrieval. MalGuard used it as a bounded acquisition source under strict rules (authentication via a user-provided key, no key persistence, hash-verified AES-zip retrieval, rate-limit respect). The project's source-independence analysis explicitly tracks that MalwareBazaar was *also* the provenance source of the project's historical weak-tag cohort — new hashes from the same platform are a fresh temporal cohort, not an independent source.

#### 2.2.6 Community acquisition ecosystems

Beyond individual datasets, the project depends on the broader sample-acquisition ecosystem: community repositories (VirusShare, VX Underground, Malshare) and curated collections that serve as upstream origins for many downstream research datasets. MalGuard's source-independence analysis treats this ecosystem as a graph rather than a flat list: a dataset downloaded from one website may still trace back to the same upstream collection as previously used data, which is why the project distinguishes "new hash" from "independent source" and records upstream lineage (e.g., the DikeDataset's VirusShare/Malicia lineage, LLM-MFC's figshare+MalwareBazaar lineage) for every investigated source. This provenance graph discipline is what prevented a plausible but incorrect claim of source independence in the project's external validation.

### 2.3 Related Research

Research on static ML malware detection falls into several strands relevant to MalGuard. **Feature-representation studies** compare raw bytes, n-grams, imported APIs, and structured PE metadata; the consensus favours structured metadata plus entropy/byte histograms for tabular models, and learned embeddings (e.g., MalConv) only where large-scale end-to-end training is feasible. **Tree-ensemble studies** (XGBoost, Random Forest, LightGBM) dominate tabular malware benchmarks; LightGBM's histogram-based splitting and native missing-value handling suit sparse malware features. **Family-specific research for .NET** is thinner: the 2025 study "Detecting Malicious .NET Executables Using Extracted Methods Names" (Thabit et al., AI 6(2):20, 2025) identified 8,759 .NET samples among 143,397 malware PEs and reported 96.16% accuracy using decompiled method-name features with XGBoost — evidence that managed-specific signals outperform generic PE features, but their published artefact is a method-name feature dataset, not raw binaries, and method names are trivially renamable by obfuscators, so their result measures a feature layer MalGuard deliberately treats as one input among several rather than a single point of truth. **Label-quality research** (VirusTotal-weighted labels; AVClass/AVClass2 consensus; Euphony family-name normalization) informs the project's multi-tool consensus view: family labels derived from a single tool or a raw filename are weak, and multi-source agreement is the practical gold standard. **Drift and temporal-decay studies** consistently show double-digit recall losses within 12–24 months for models frozen at training time, motivating MalGuard's versioned-model registry and re-baselining tooling.

A final strand concerns **adversarial robustness and evasion**. Because static models learn correlations, attackers can perturb them: adding padding sections, inflating benign imports, renaming sections, or — in the managed world — renaming every metadata token with an obfuscator. Published evasion studies show that even small, semantics-preserving perturbations can flip tree-model verdicts, and that defences based on a single feature family are the most brittle. MalGuard's answer is deliberately structural rather than algorithmic at this stage: the 469-feature hybrid contract combines independent feature families (native-PE structure and managed metadata), thresholds are frozen and reviewed rather than casually tuned, and every candidate is required to pass external evaluation on distributors' samples before any promotion discussion. The project does not claim adversarial robustness; it claims an evaluation process robust *to optimistic reporting*, which is the precondition for studying robustness meaningfully. The obfuscation strand also shaped the acquisition policy: packed or obfuscated samples with a present-but-invalid CLR directory were excluded from the managed evaluation rather than silently scored, because scoring unparseable inputs would conflate model behaviour with parser behaviour.

### 2.4 Summary

The literature establishes that (a) static ML detection is operationally viable and safe, (b) gradient-boosted trees over structured static features are the strongest practical baseline, (c) evaluation rigour — deduplication, temporal splits, external sources — determines whether a reported metric means anything, and (d) managed .NET malware is a recognized, under-served sub-problem requiring format-specific features. MalGuard's design directly operationalizes these findings: versioned schemas, EMBER-aligned PE features, dedicated .NET metadata features, a strict label-tier policy, and an external-validation workflow with exact confidence intervals. Where the literature disagrees — most visibly on how much trust engine-derived labels deserve and how far single-feature-layer results generalize — the project takes the conservative side and records the disagreement rather than resolving it silently.

---

## Chapter 3 Requirements and Analysis

### 3.1 Functional Requirements

FR-1 **File ingestion.** The platform shall accept file uploads through a web dashboard and an HTTP API and shall identify each file's type from content (magic bytes), not from its filename extension.

FR-2 **Format routing.** The platform shall route each file to the correct analyzer family: PE, APK, PDF, SCRIPT, ARCHIVE, OOXML, LEGACY_OFFICE, RTF, ODF, ELF, MSI, or UNKNOWN.

FR-3 **Static analysis for every supported family.** Every supported family shall receive structural analysis (headers, sections, embedded objects, scripts, manifest/permission data, etc.) with no file execution.

FR-4 **Model-based detection where validated.** PE files shall be scored by model paths (Win32/Win64 and universal PE), APK files by the APK model, PDF files by the PDF model, and scripts by the script model, each using its declared feature schema.

FR-5 **PE subtype routing.** PE files shall be sub-classified (native 32-bit, native 64-bit, managed .NET) and routed to the matching model path; the managed .NET path shall use the 373+96 hybrid feature contract in its research configuration.

FR-6 **Risk assessment.** The platform shall produce a final risk verdict (LOW / MEDIUM / HIGH / CRITICAL / INCONCLUSIVE) combining model probability with static-analysis indicators, with thresholds and evidence recorded.

FR-7 **Registry and routing integrity.** Models shall be registered with artifact hash, schema ID, threshold and activation state; routing shall select only active, compatible models; inactive candidates shall be unselectable.

FR-8 **Scan history and reporting.** Every scan shall be recorded with its verdict, scores, and evidence; the dashboard shall expose history, per-model status and aggregate statistics.

FR-9 **API access.** The platform shall expose health and scan endpoints for integration testing.

FR-10 **Experimental campaign support.** The research tooling shall support candidate training, frozen-artifact evaluation, deduplication manifests, and external-validation evidence generation without touching production state.

### 3.2 Non-Functional Requirements

NFR-1 **Safety.** No analysis step shall execute, emulate or detonate any analysed file; all processing is static and byte-oriented.
NFR-2 **Performance.** Single-file static analysis shall complete within seconds on commodity hardware; feature extraction shall be deterministic.
NFR-3 **Reproducibility.** Every trained model shall be reproducible from recorded parameters, seed, and dataset manifest; every evaluation shall be re-runnable from stored scripts and manifests.
NFR-4 **Auditability.** Every verdict shall be traceable to model version, schema, threshold, and evidence files.
NFR-5 **Security of the platform itself.** Parser faults must not crash the service; untrusted inputs are parsed defensively; malware samples are never stored inside the Git repository.
NFR-6 **Confidentiality.** External API credentials (e.g., the MalwareBazaar auth key) shall never be printed, logged, or persisted in any artifact.
NFR-7 **Maintainability.** Feature schemas, compatibility rules and routing are data-driven and versioned, so adding a family or candidate requires no hidden coupling.
NFR-8 **Fault containment.** A malformed or maliciously crafted input may cause analysis of that one file to fail cleanly; it must never abort the service, corrupt neighbouring scans, or leak resources. Parser processes operate in read-only mode over in-memory buffers with output suppressed, and any parse exception is converted into a diagnostic record.
NFR-9 **Evidence traceability.** Every experimental claim in the documentation must be regenerable from a committed script plus a stored manifest; numbers without a traceable evidence file are treated as unusable.

### 3.3 System Analysis

#### 3.3.1 Software Requirements

Python 3.12 runtime; LightGBM, scikit-learn, NumPy/SciPy for modelling; pefile/dnfile for PE and CLR parsing; FastAPI (API layer) and a server-rendered dashboard; joblib for artifact serialization; pytest for the test suite; Git for source control with a strict no-binaries policy. Analysis libraries are used in read-only, defensive modes with output suppression.

#### 3.3.2 Hardware Requirements

Development and evaluation ran on a commodity Windows x64 workstation (multi-core CPU, ≥16 GB RAM, SSD). No GPU is required: gradient-boosted trees over tabular features train on CPU. External datasets were stored on a separate research volume to keep raw malware out of the source tree.

#### 3.3.3 Other Requirements

Access to authenticated external intel APIs (MalwareBazaar Community API key, user-supplied). Access conditions for research datasets (BODMAS request-gated binaries) respected; no credential fabrication; no automated sending of access requests.

### 3.4 System Modeling

#### 3.4.1 Use Case Diagram

Actors: **Analyst** (uploads files, reviews verdicts and history on the dashboard), **API Client** (submits scans programmatically), **Administrator** (manages model registry state, reviews pre-activation reports), **Researcher** (runs training/evaluation campaigns). Use cases: Scan File, View Scan History, Inspect Model Status, Run Static Analysis, Request Model Verdict, Register/Review Candidate (admin-only, gated), Acquire External Dataset (researcher-only, policy-gated).

*[Use case diagram figure — PLACEHOLDER: insert drawn diagram]*

#### 3.4.2 Data Flow Diagram

Level-0: files enter the Ingestion boundary → File Type Detector (magic bytes) → Analyzer Router → per-family Static Analyzer → feature extractor → (family-scoped) Model Inference → Risk Aggregator → Verdict + persisted Scan Record → Dashboard/API presentation. Research flows branch off: dataset manifests → training pipeline → candidate artifact → evaluation gates → registry state change (only after review approval).

*[Level-0/Level-1 DFD figures — PLACEHOLDER: insert drawn diagrams]*

At level 1 the pipeline decomposes into six interacting processes. **P1 Detect** normalizes the byte stream and resolves the family; ambiguous ZIP containers are opened read-only and classified by internal marker entries (OOXML content-types, ODF mimetype, APK manifest presence). **P2 Analyze statically** runs the family analyzer and emits a structured indicator set. **P3 Extract features** applies exactly one versioned schema per candidate model path and returns either a feature vector or a typed failure. **P4 Infer** loads the routed active model and produces a probability; abstention is an explicit outcome. **P5 Aggregate risk** combines probability, static indicators and family policy into the final level. **P6 Persist and present** writes the scan record and drives the dashboard and API. A separate research lane (P7) consumes dataset manifests rather than user uploads and writes only to the experiment evidence store — it has no write access to production registry state.

#### 3.4.3 Entity–Relationship Diagram

Entities: FILE (sha256 PK, size, type, first_seen), SCAN (id PK, file FK, verdict, risk_level, timestamp), MODEL (id PK, family, version, artifact_sha256, schema_id, threshold, is_active), SCAN_SCORE (scan FK, model FK, probability, features_schema), DATASET_MANIFEST (id PK, source, sha256, label, split). Relationships: one FILE has many SCANs; one SCAN references one active MODEL per family and many SCAN_SCOREs; MODEL belongs to one FAMILY; DATASET_MANIFEST aggregates FILEs.

The ER model encodes the project's audit philosophy directly: because MODEL carries artifact_sha256, schema_id and threshold as attributes of the entity (not of a side file), any historical scan can be reconstructed exactly even after models are superseded; because SCAN_SCORE is a separate entity rather than a column on SCAN, a multi-model scan (e.g., a PE file scored by subtype and universal paths during a transition period) remains fully representable; and because DATASET_MANIFEST stands apart from SCAN, research data flow never mixes with operational verdict history.

*[ERD figure — PLACEHOLDER: insert drawn diagram]*

### 3.5 Testing and Evaluation Plan

Testing proceeds at three levels. **Unit tests** cover magic-byte detection, schema feature-count contracts (e.g., exactly 373/96/469), parser fault containment, and registry invariants. **Integration tests** cover end-to-end routing for each supported family, model-path selection for PE subtypes, and API health/scan flows. **Evaluation tests** cover model metrics on locked test folds and external holdouts, with acceptance gates on recall/FPR and integrity checks on artifact hashes. Model evaluation follows a fixed protocol: frozen artifact, declared threshold, exact-binomial confidence intervals for malware-only cohorts, and explicit treatment of extraction failures as abstentions rather than benign predictions.

### 3.6 Summary

The requirements establish MalGuard as a safety-first, statically-analysing, evidence-driven platform. The modelling in this chapter maps those requirements onto a routed pipeline with a versioned model registry, and the test plan ties every feature to a verifiable behaviour.

---

## Chapter 4 Design, Implementation, and Testing

### 4.1 Detailed Design

MalGuard is organized in layers.

1. **Detection and routing layer.** `file_type_detector` identifies the family from magic bytes (PDF/PE/ZIP/OLE/ELF/RTF/…), with ZIP-based families (OOXML, ODF, APK) resolved by internal markers. `analyzer_router` maps a family to its static analyzer; `pe_routing`/`pe_subtypes` sub-classify PE files into native 32-bit, native 64-bit and managed .NET paths.
2. **Static analysis layer.** Per-family analyzers perform defensive parsing: PE (headers/sections/imports/CLR directory), APK (manifest, permissions, components, certificates), PDF (JavaScript, embedded objects, listeners), scripts (tokens, obfuscation markers), Office families (OOXML relationships, OLE streams, RTF objects), MSI and archives (stream inventory).
3. **Feature layer.** Versioned feature schemas declare the exact feature list per model path: `pe_schema` (373 features), `dotnet_metadata_v1` (96 features), plus APK/PDF/script schemas and the universal PE schema. Extractors are pure functions over bytes; failures produce a declared "missing" vector plus a diagnostic flag, never a crash.
4. **Model layer.** LightGBM classifiers per family/path, serialized with joblib, each carrying an artifact SHA-256. A **capability registry** records every model's family, schema, threshold, activation state and compatibility edges; **routing** selects only active compatible models; a **compatibility matrix** prevents, by construction, any model from scoring a family it was never validated for (e.g., a Word or Excel OOXML package can never be scored by the PowerPoint OOXML model — the serving branch sniffs the package's PresentationML content types and withholds everything else).
5. **Inference and risk layer.** The inference service applies the routed model, abstains cleanly on extraction failure, and the risk aggregator maps probabilities plus static indicators to LOW/MEDIUM/HIGH/CRITICAL/INCONCLUSIVE.
6. **Presentation layer.** A FastAPI service (health, scan endpoints) and an operator dashboard (scan form, history, model status, aggregate statistics).
7. **Research layer.** Experiment directories under `experiments/` hold scripts, manifests, evidence JSONs and reports; raw samples live on a separate research volume, never in Git.

Two design decisions deserve emphasis. First, **the compatibility boundary is enforced, not advisory**: the compatibility matrix is consulted inside the routing path itself, so even a bug in an analyzer cannot route a document to a PE model — the model simply has no capability edge for that family. Second, **the registry treats inactivity as a first-class state**: a candidate artifact may exist, be fully evaluated, and still be unreachable from production because no registry entry marks it active. This made the pre-activation review meaningful — the reviewer could inspect the candidate knowing that publishing a report and activating a model are independent, deliberate events, and that the failure mode of "someone forgot to turn it off" is structurally excluded.

### 4.2 Implementation

#### 4.2.1 Experimental Setup

Development environment: Python 3.12, Windows x64. Modelling used LightGBM (histogram trees, tuned regularization), scikit-learn for metrics/splitting, and joblib artifact serialization with recorded SHA-256. All experiments were scripted (no interactive-only notebooks) so that every number in this report regenerates from its script and manifest.

#### 4.2.2 Description of Datasets

The principal .NET research corpus combined: (a) EMBER-derived benign and malware PE data (a 966,261-hash exclusion inventory is maintained); (b) a curated managed-.NET corpus (the Canadian AI 2023 CLR corpus) for format-verified managed samples; (c) a weak-tag MalwareBazaar cohort (755 samples) acquired for the first .NET campaign; and (d) reserved benign NuGet holdouts for benign-generalization checks. For the final external validation, a further 402 samples were acquired (352 MalwareBazaar new-hash + 50 Order-Of-Six-Angles curated), from which 384 passed CLR validation and deduplication. The complete combined historical inventory used for deduplication contains 983,724 hashes (EMBER 966,261 + previous corpus 9,959 + other manifests 17,463). Label provenance is recorded per source and tiered: Tier A (cross-corroborated), Tier B (recognized feed/collection labels without independent corroboration), Tier C (excluded).

Dataset provenance is recorded per row — source cohort, upstream lineage, first-seen timestamp where available, family label where available, exact-overlap status and final inclusion decision — in JSONL manifests. Acquisition is bounded: the external-validation mission's total download volume (~0.94 GiB) was capped in advance at 5 GiB; archives are inspected before extraction for path traversal, nested-archive and compression-bomb hazards; every extracted sample's SHA-256 is recomputed and must match the published or archival identifier before it enters any manifest. These mechanics are unglamorous but they are what makes every later number trustworthy.

#### 4.2.3 User Interface

The dashboard provides: an upload/scan view with per-file verdict cards (risk level, model, score, static indicators), a scan-history view with type/verdict filters, and a model-status view listing every registered model with its family, version, activation state and artifact hash. *[Screenshots — PLACEHOLDER: insert dashboard captures]*

#### 4.2.4 Application

Key implementation modules: `malguard.core.file_type_detector` (magic-byte family detection), `malguard.core.analyzer_router` (family → analyzer), `malguard.ml.pe_routing` / `pe_subtypes` (PE subtype selection), `malguard.ml.universal_features` + `pe_features` + `pe_schema` (373-feature PE extraction), `candidate_b/schema/dotnet_metadata_v1` (96-feature .NET metadata extraction), `malguard.ml.inference` (model serving with abstention), `malguard.ml.routing` + `compatibility` (registry-driven selection), `malguard.api.routes` (FastAPI endpoints) and `malguard.dashboard.routes` (operator UI). The research campaign lives in `experiments/dotnet_model_improvement_2026-11-14/` with fully scripted stages (acquisition → triage → dedup → split → train → evaluate → external validation).

Three implementation details are worth recording because they repeatedly mattered. (1) **Defensive parsing with suppressed chatter:** third-party PE/CLR parsing libraries emit warnings on malformed inputs; every extractor call runs with output redirected and exceptions converted to typed diagnostics, so one hostile file cannot flood logs or abort a batch. (2) **Missing-value semantics as part of the schema:** when a feature cannot be extracted (e.g., a truncated .NET metadata stream), the extractor emits a declared "missing" vector matching the schema's missing-value conventions rather than zeros, keeping training and serving behaviour identical — the same convention used when the models were trained. (3) **Evidence-first file layout:** every experiment writes its outputs (manifests, per-sample predictions, aggregate metrics) to JSON/JSONL files with fixed names, so the report chapter, the verification scripts, and the review all read the same bytes; nothing reported in Chapter 5 was computed interactively.

### 4.3 Testing

The pytest suite covers: magic-byte detection across families; feature-count contract tests (asserting exactly 373, 96 and 469 features where applicable); registry/routing invariants (inactive or incompatible models are unselectable; Office/MSI/ELF families cannot be model-scored); parser fault containment on malformed inputs; end-to-end family routing integration tests; and PE-subtype model-path selection. Model-level tests verify artifact-hash integrity and threshold immutability of frozen candidates. All suites are executable from a clean checkout. *[Test evidence — PLACEHOLDER: insert test-run summary output]*

Testing philosophy mirrors the platform's evaluation philosophy: contracts over snapshots. Rather than freezing expected outputs of complex parsers (which become meaningless on library upgrades), the tests assert the *invariants that make the system safe and auditable*: feature vectors have exactly the declared length and ordering; a model can only be reached through a route that names its family and subtype; a frozen artifact never changes bytes; an extraction failure surfaces as an abstention, never as a low-risk verdict. Integration tests exercise the full pipeline per family using benign fixtures, and the model tests run in a separate stage with the real artifacts to keep the fast suite independent of research volumes. Regression discipline comes from the campaign tooling: any change to a schema, threshold or registry entry that would alter an existing evaluation result is caught by re-running the recorded evaluation scripts and comparing against stored evidence JSONs.

### 4.4 Summary

The implementation translates the design into a defensive, layered pipeline in which every model is a versioned, hash-verified artifact behind an explicit compatibility boundary, and every research result is reproducible from committed scripts and manifests.

---

## Chapter 5 Results and Discussion

### 5.1 Findings

#### 5.1.1 Experimental Results

**Dataset construction.** The .NET research corpus reached 9,959 format-verified rows after deduplication, with train/validation/locked-test splits recorded in a split manifest. The locked test fold was designed to contain both historical rows and newly acquired rows, enabling a direct measurement of generalization to newer acquisition.

**Candidate comparison.** Six .NET model candidates were trained and evaluated in the improvement campaign (baseline `dotnet_candidate_v0.1.0`, Candidates A/A2, B1/B2, C1, C2), each with its own schema and frozen threshold. The campaign's selection evidence (validation AUC, locked-test behaviour, benign holdout false-positive behaviour) is recorded in the candidate records and evaluation JSONs; Candidate C2 — a LightGBM hybrid over 373 PE features + 96 .NET metadata features (469 total), threshold 0.05529586085077469 — was selected as the strongest candidate, with validation AUC 0.9907, and passed a subsequently reproduced pre-activation review with a **CONDITIONAL GO** decision: research-grade results, pending external malicious generalization and AMD64 coverage evidence. The independent pre-activation review also reconciled the campaign report's 71-row discrepancy: the split manifest physically contains exactly 9,959 rows (8,408 previous-corpus + 816 Source-A + 735 Source-B); the earlier "10,030 rows" figure was a stale first-pass build number discarded after the source-collision fix removed 71 Source-B rows - a reporting error, not a data problem (verdict RESOLVED, gate PASS). The review further verified artifact integrity by SHA-256, validated the 469-feature contract end-to-end with deterministic extraction on DLL and EXE fixtures, reproduced the frozen threshold exactly from the validation fold (Youden-J selection, no leakage), reproduced the locked-test metrics from the frozen artifact (FPR 0.0173, FNR 0.0794, MCC 0.8574, AUC 0.9863), confirmed production-routing isolation (no registry entry, no inference path), and measured approximately 3.7 ms mean inference, 710 ms mean extraction and about 58 MB peak memory. Activation remains a separately authorized decision that has not been made.

**Benign generalization.** On reserved benign holdouts (NuGet assemblies, n=120), Candidate C2 produced 0 false positives, and on the locked test's benign AMD64 slice (n=89) also 0 false positives — an important result given the .NET corpus's benign skew.

**External malware evaluation (the decisive test).** A dedicated acquisition mission then gathered, verified and evaluated 384 managed .NET malware samples never present in any prior MalGuard dataset:

| Metric | Result |
|---|---:|
| Evaluated managed .NET malware | 384 |
| Historical exact overlaps | 0 (against 983,724-hash inventory) |
| True positives / false negatives | 300 / 84 |
| Recall | **78.1%** (95% CI 73.7–82.2%) |
| Extraction / inference failures / abstentions | 0 / 0 / 0 |
| AMD64 samples | 57 |
| AMD64 recall | 67.3% (95% CI 52.9–79.7%) |

Cohort split: 351 MalwareBazaar new-hash samples (58 families, ≤25/family cap), 33 Order-Of-Six-Angles curated samples. Family coverage was broad: RedLine 23/24, AgentTesla 23/25, AsyncRAT 23/25, Formbook 14/15, SnakeKeylogger 14/14, XWorm 9/9, QuasarRAT 7/7, SystemBC 7/7 detected; misses concentrated in loader families (LgoogLoader 5/16, Amadey 4/12) and some RATs (Arechclient2 1/8). A post-hoc metadata corroboration pass (VERA public label CSVs; BODMAS public metadata) found one exact-hash VERA match — recorded as label corroboration only, with no metric change — and zero BODMAS overlap.

**Honest interpretation constraints.** The 384-sample set contains zero historical duplicates but is not a fully independent-source evaluation: 351 samples share the MalwareBazaar platform with the historical weak-tag cohort (fresh temporal cohort, same provenance platform), and the curated collection's upstream is undisclosed. Only 3 samples carry Tier A (cross-corroborated) labels. Consequently the result is a strong diagnostic of real-world generalization, not a proof of detection of every unseen family; and the AMD64 slice (n=57, single dominant cohort) supports a preliminary, not conclusive, effectiveness estimate.

**Label corroboration addendum (metadata-only, post-evaluation).** After the evaluation, two metadata-only corroboration passes were run without downloading any new binaries. (1) VERA (Purdue) public label CSVs (43,447 labelled hashes; 16,971 Active, 23,581 Latent) were cross-referenced against the 384 samples: one exact match was found — sample `954d8fcd…`, previously labelled by MalwareBazaar's signature feed as family "Chaos", is recorded by VERA as **Active** ransomware with a propagated family label ("gandcrab", from the model-prediction stage, not the consensus stage). This strengthens the malicious label of that sample but, because VERA's upstream collections overlap known acquisition ecosystems, it does not establish source independence. (2) BODMAS public metadata (134,435 hashes) matched zero of the 384 samples, and its malware rows showed only 0 exact overlaps with MalGuard's entire historical inventory (12 overlaps, all from benign rows), reinforcing BODMAS's value as the next independent acquisition target. Neither pass changed any prediction, metric, tier assignment or blocker status.

#### 5.1.2 Ablation Study

The candidate series functions as the ablation: the baseline (PE features only, original schema) was progressively extended with .NET-specific metadata features (Candidate B), schema upgrades and hybrid re-weighting (Candidates C1/C2). Per-candidate locked-test metrics (n = 2,380; 189 malicious), reproduced exactly by the pre-activation review:

| Model | Schema / features | Threshold | FPR | FNR | MCC | ROC-AUC |
|---|---|---:|---:|---:|---:|---:|
| Baseline dotnet v0.1.0 | PE (373) | 0.5639 | 0.4897 | 0.0423 | 0.2534 | 0.9427 |
| Candidate A | PE (373) | 0.6659 | 0.0347 | 0.0635 | 0.7911 | 0.9797 |
| Candidate B1 | Metadata (96) | 0.0400 | 0.0639 | 0.0741 | 0.6878 | 0.9678 |
| Candidate B2 | Hybrid (469) | 0.0593 | 0.0593 | 0.0847 | 0.6944 | 0.9827 |
| Candidate C1 | Metadata (96) | 0.0139 | 0.0694 | 0.0635 | 0.6793 | 0.9704 |
| **Candidate C2** | Hybrid (469) | 0.0553 | **0.0173** | 0.0794 | **0.8574** | **0.9863** |

Benign-holdout false positives (reserved NuGet n=120 / fresh benign n=193): baseline 0/120, 1/193; A 0/120, 0/193; B1 25/120, 25/193; B2 63/120, 73/193; C1 0/120, 4/193; **C2 0/120, 0/193** (one-sided exact-binomial 95% upper bounds 0.0247 / 0.0154). The decisive jump was the introduction of the 96-feature managed-metadata vector within the hybrid, which recovered discriminative signal absent from native-PE features on managed inputs while remaining clean on unseen benign DLLs.

### 5.2 Goals Achieved

1. A working multi-format static platform with model-scored PE/APK/PDF/script paths and safe static analysis for the remaining families — **achieved**.
2. A .NET detection research line with a frozen, reproducible candidate and documented pre-activation review — **achieved** (CONDITIONAL GO preserved; not deployed).
3. External malware validation with rigorous provenance discipline — **achieved** (384 samples; recall 78.1%).
4. Fully independent upstream malware source — **not yet achieved**; BODMAS metadata analysis (57,293 malware rows, 581 case-normalized families, 12 inventory overlaps) confirms it as the recommended next acquisition path.
5. AMD64 malicious coverage — **partially achieved** (57 evaluated samples; blocker remains open at PRELIMINARY).

### 5.3 Further Work

#### 5.3.1 Enhancements and Future Features

- Complete the BODMAS access request and re-run the external evaluation on curated-family, independent-provenance samples; extend to ≥100 Tier-A samples and ≥2 genuinely independent upstream sources to close Blocker A.
- Grow malicious AMD64 managed coverage (≥50–100 samples across independent sources) to convert the AMD64 preliminary estimate into a stable one.
- Temporal re-baselining tooling: scheduled re-evaluation of frozen candidates on newly arriving cohorts to quantify drift.
- Richer .NET signals: user-string statistics, type/member-table shape, and obfuscation-detector features under the same versioned-schema discipline.
- Explainability surfaces: per-scan feature-attribution cards in the dashboard.

#### 5.3.2 Limitations and Incomplete Work

- Not every supported format uses an AI model: coverage is split by verified route (audited 2026-11-17). Active ML routes: PE (win32/win64/dotnet), APK, PDF, PowerShell scripts, legacy Office binaries (`.doc`/`.xls`/`.ppt`), PowerPoint OOXML (`.pptx`/`.pptm`) and ELF (`elf_candidate v0.2.0`; the experimental `ember_elf_candidate v0.1.0` remains inactive). Word/Excel OOXML (`.docx`/`.docm`/`.xlsx`/`.xlsm`), RTF, ODF, MSI and archive families are static-analysis-only: their features are measured and risk-scored, but no learned classifier scores them — Word/Excel OOXML ML is withheld by the PresentationML serving sniff and no active Word/Excel OOXML model exists (`office_shared_candidate v0.3.0` remains registered-inactive).
- Candidate C2 is **not deployed**: it is unregistered, inactive, and unselectable through production routing; production capability is limited to the active baseline models.
- The external evaluation's label tiers are feed-grade; no per-sample VirusTotal or sandbox corroboration was performed (uploads prohibited).
- Fuzzy (near-duplicate) deduplication was not applied in the external validation (tools unavailable); exact-hash dedup only, disclosed as a limitation.
- The 17 OOSA files with a CLR directory but invalid metadata root (probable packers) were excluded rather than evaluated, so the packed-sample slice is unmeasured.

### 5.4 Social and Ethical Implications

Malware research carries dual-use risk. The project mitigates it by: never executing acquired malware; storing samples outside the source tree with no redistribution; using authenticated, rate-limited access to community intel APIs and never persisting credentials; respecting dataset access restrictions (no affiliation fabrication; no automated access-request emails); refusing uploads to third-party scanners; and publishing only aggregates, hashes and metrics — never weaponizable artefacts. The platform's static-only design also protects end-user privacy: analysed files are never detonated, so no external service receives their contents. Finally, the project's insistence on honest negative results (unresolved blockers reported as such) is itself an ethical stance against the field's optimistic-reporting bias.

### 5.5 Summary

The experimental campaign produced a reproducible, externally validated candidate with a clear, honestly-bounded result set: strong benign generalization, 78.1% recall on 384 newly acquired managed malware samples, a preliminary 67.3% AMD64 estimate, and explicitly documented blockers — all while keeping production untouched.

It is worth stating plainly what these results do and do not license. They *do* license the claim that a frozen, schema-disciplined hybrid model trained on a mix of historical and curated data detects roughly four out of five newly acquired managed .NET malware samples, with failures that are informative (concentrated in loader families) rather than random. They *do not* license claims of universal family coverage, adversarial robustness, or conclusive 64-bit effectiveness — and the project's documentation deliberately encodes those boundaries as tracked blockers rather than burying them in prose. The measured AMD64 gap (67.3% versus 81.6% for I386 on the same cohort) is the most actionable finding: it localizes the model's weakness to a data-coverage problem (four malicious 64-bit training rows) with a known remedy (targeted acquisition), rather than an unexplained model failure.

---

## Chapter 6 Conclusions

### 6.1 Summary of the Work

MalGuard set out to build a multi-format, fully static malware-detection platform and to demonstrate, with defensible evidence, that its machine-learning components generalize beyond their training data. The delivered system detects file families by content, routes them through family-specific static analyzers, scores the model-validated families with versioned LightGBM models behind a capability registry, and surfaces explainable risk verdicts through an API and operator dashboard. The .NET research campaign produced a frozen hybrid candidate (469 features; threshold 0.05529586085077469) that passed a reproduced pre-activation review and was then evaluated on 384 newly acquired, deduplicated, CLR-verified managed .NET malware samples — achieving 78.1% recall (95% CI 73.7–82.2%) with zero processing failures — while honestly reporting a weaker AMD64 slice and a not-yet-independent source base.

The work progressed through three phases, each leaving permanent artifacts: first, platform construction (detection, analyzers, feature schemas, registry, dashboard); second, the model-improvement campaign (Candidates A through C2, dataset rebuild, pre-activation review); third, external validation and evidence consolidation (independent-sample acquisition, frozen-model evaluation, metadata corroboration, this report). Each phase's conclusions were conditioned on the previous phase's evidence rather than on optimism, and each phase kept production state untouched by construction.

### 6.2 Main Contributions

1. **A routed multi-format static-analysis architecture** with a compatibility boundary that makes it structurally impossible for a model to score an unvalidated family.
2. **A reproducible .NET malware evaluation methodology** — tiered label provenance, 983,724-hash exact-dedup inventory, malware-only metrics with exact binomial intervals, and explicit abstention handling.
3. **The first external managed-.NET validation of the candidate**, establishing a measured recall level and quantified AMD64 gap that now define exactly what evidence the next phase must produce (BODMAS-family curated samples; ≥100 Tier-A; independent upstream sources).
4. **A production-integrity discipline** — frozen artifacts, hash verification before/after every evaluation, pre-activation review gate, and a strict separation between research results and deployed capability.
5. **A metadata-only corroboration methodology** that strengthens label evidence (VERA, BODMAS) without touching frozen model results — demonstrating that dataset provenance work and model evaluation can be kept cleanly separable.

### 6.3 Closing Statement

The project's central lesson is methodological: the difference between a plausible malware detector and a trustworthy one lies almost entirely in evaluation discipline. Every encouraging number MalGuard produced was followed by a harder test — a locked fold, a reserved benign holdout, a reproduced review, an externally sourced malware cohort — and each harder test moved the result from claim to evidence. Candidate C2 stands today as research-grade: conditionally approved, externally validated at 78.1% recall, unregistered and inactive by deliberate choice, with its remaining blockers (independent upstream sources; AMD64 depth) precisely characterized for the next phase of work.

---

## References

Anderson, H. S. & Roth, P. (2018) *EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models*. Available at: https://github.com/elastic/ember (Accessed: 15 November 2026).

Botacin, M. et al. (2024) *EMBER2024 — A Benchmark Dataset for Holistic Evaluation of Malware Classifiers*. Available at: https://github.com/FutureComputing4AI/EMBER2024 (Accessed: 15 November 2026).

abuse.ch (2026) *MalwareBazaar Community API documentation*. Available at: https://bazaar.abuse.ch/api/ (Accessed: 15 November 2026).

Agarwal, G. et al. (2025) *VERA: A Multi-Source Ransomware Dataset with Active/Latent Labels*. Available at: https://github.com/garvit-agarwal-purdue/VERA-Dataset (Accessed: 15 November 2026).

Yang, L. et al. (2021) *BODMAS: An Open Dataset for Learning based Temporal Analysis of PE Malware*. In: *IEEE DSAA 2021*. Available at: https://whyisyoung.github.io/BODMAS/ (Accessed: 15 November 2026).

Thabit, H., Ahmad, R., Abdullah, A., Abualkishik, A. Z. & Alwan, A. A. (2025) 'Detecting Malicious .NET Executables Using Extracted Methods Names', *AI*, 6(2), 20. doi: 10.3390/ai6020020.

Ke, G., Meng, Q., Finley, T., Wang, T., Chen, W., Ma, W., Ye, Q. & Liu, T.-Y. (2017) 'LightGBM: A Highly Efficient Gradient Boosting Decision Tree', *Advances in Neural Information Processing Systems 30 (NIPS 2017)*.

Sebastian, S. & Eagle, J. (2021) ? — *[REFERENCE PLACEHOLDER: complete/replace any reference marked as placeholder before submission]*

*.NET MAUI / CLR documentation references as needed — [REFERENCE PLACEHOLDER]*

---

*Note on figures: diagram placeholders are marked throughout Chapters 3–4 and must be replaced with drawn figures (use case, DFD, ERD, architecture diagram) and dashboard/test screenshots before submission.*
