"""Upgrade the reviewed TM471B report in place (on a copy).

Source : I:\\Graduation Project Report\\MalGuard_TM471B_PartB_Final_Reviewed.docx  (NEVER modified)
Output : I:\\Graduation Project Report\\MalGuard_TM471B_PartB_Final_Updated.docx

Targeted insertions only: new subsections, tables, reference entries, and
limitation/summary updates integrate the latest verified MalGuard research
(.NET campaign, pre-activation review, external validation, metadata
corroboration). All existing reviewed content, styles, figures and tables are
preserved untouched, except one documented redundancy removal (a duplicated
limitation bullet in 5.3.2).

Idempotent: always rebuilds DST from SRC.
"""
from __future__ import annotations

import shutil
from pathlib import Path

import docx

SRC = Path(r"I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Reviewed.docx")
DST = Path(r"I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Updated.docx")
shutil.copyfile(SRC, DST)
doc = docx.Document(str(DST))
paras = doc.paragraphs

cur = None  # insertion cursor element


def emit(text, style=None):
    global cur
    p = doc.add_paragraph(text, style=style)
    if cur is not None:
        cur.addnext(p._element)
    cur = p._element
    return p


def emit_table(rows):
    global cur
    tbl = doc.add_table(rows=len(rows), cols=len(rows[0]))
    try:
        tbl.style = doc.styles["Table Grid"]
    except KeyError:
        pass
    for ri, row in enumerate(rows):
        for ci, val in enumerate(row):
            tbl.rows[ri].cells[ci].text = str(val)
    if cur is not None:
        cur.addnext(tbl._element)
    cur = tbl._element
    return tbl


def find(pred, start=0):
    for i in range(start, len(paras)):
        if pred(paras[i]):
            return i
    raise LookupError


TCAP = "TableCaption"

# ---------- anchors (indices refer to the reviewed source layout) ----------
i_24 = find(lambda p: p.style.name == "Heading 2" and p.text.strip().startswith("2.4"))
i_inf_h4 = find(lambda p: p.style.name == "Heading 4" and p.text.strip() == "Inference Service")
i_52 = find(lambda p: p.style.name == "Heading 2" and p.text.strip().startswith("5.2"))
i_532_end = 381
i_55 = find(lambda p: p.style.name == "Heading 2" and p.text.strip().startswith("5.5"))
i_55_text = next(i for i in range(i_55 + 1, len(paras)) if paras[i].text.strip().startswith("This chapter presented"))
i_61 = find(lambda p: p.style.name == "Heading 2" and p.text.strip().startswith("6.1"))
i_61_first = next(i for i in range(i_61 + 1, len(paras)) if paras[i].text.strip().startswith("Key technical achievements"))
i_62 = find(lambda p: p.style.name == "Heading 2" and p.text.strip().startswith("6.2"))
i_62_last = next(i for i in range(i_62 + 1, len(paras)) if paras[i].text.strip().startswith("Reproducible Experimentation Framework"))
i_concl = next(i for i, p in enumerate(paras) if p.text.strip().startswith("In conclusion, MalGuard demonstrates"))
i_refs = find(lambda p: p.style.name == "Heading 1" and p.text.strip() == "References")
i_last_ref = i_refs + 1
while i_last_ref < len(paras) and paras[i_last_ref].style.name == "EndNote Bibliography":
    i_last_ref += 1
i_last_ref -= 1
i_arabic_end = len(paras) - 1
while not paras[i_arabic_end].text.strip():
    i_arabic_end -= 1

# ---------- 2.3.4 ----------
cur = paras[i_24 - 1]._element
emit("2.3.4 Managed .NET Malware Detection and Label-Provenance Research", "Heading 3")
emit("A distinct strand of recent research addresses Windows binaries built on managed runtimes. Thabit et al. (2025) identified 8,759 .NET samples among 143,397 malware PE files and reported 96.16% accuracy using statically extracted method-name features with XGBoost, but their published artefact is a method-name dataset rather than raw binaries, and method names are trivially renamable. Dataset-provenance research reinforces this caution: BODMAS (Yang et al., 2021) provides curated family labels and timestamps for 57,293 malware samples; VERA (Agarwal et al., 2025) separates behaviourally verified 'Active' ransomware labels from unconfirmed 'Latent' ones; and repositories such as MalwareBazaar (abuse.ch, 2026) provide hash-addressed access whose provenance remains platform-bound. This project therefore requires that both the feature layer and the evaluation source be independently justified.")

# ---------- 4.2.4 managed .NET path ----------
cur = paras[i_inf_h4 - 1]._element
emit("Managed .NET Experimental Path (Candidate C2)", "Heading 4")
emit("PE subtype classification additionally supports a managed (.NET) research path that is deliberately excluded from production routing. A managed assembly is identified structurally (CLR data directory, COR20 header, BSJB metadata root) and is characterized by a dedicated 96-feature metadata schema (dotnet_metadata_v1, schema id 2fa0eee5d754d14f). The strongest experimental candidate, Candidate C2, combines this schema with the 373-feature PE schema into a 469-feature LightGBM hybrid (schema id b8183b1021864992) with a frozen threshold of 0.05529586085077469 (positive class = malicious). Candidate C2 is unregistered, inactive, and unselectable through production routing; its evaluation evidence is summarized in Chapter 5.")

# ---------- 5.1.5 ----------
cur = paras[i_52 - 1]._element
emit("5.1.5 The Managed .NET Research Campaign and Independent Pre-Activation Review", "Heading 3")
emit("The .NET research line began from a coverage problem: the original .NET candidate inherited a generic PE feature view, and candidates B1/B2, which added a 96-feature managed-metadata schema, failed on unseen benign DLLs (false-positive rates of 20.8% and 52.5% on the reserved benign holdout), showing that a metadata-only view cannot separate legitimate library structure from malicious structure. Candidate C therefore rebuilt the dataset (9,959 unique, deduplicated rows) and trained a regularized LightGBM (Ke et al., 2017) hybrid over 373 PE and 96 metadata features. Candidate C1 (metadata-only) reached validation AUC 0.9792; Candidate C2 (469-feature hybrid) reached 0.9907 and was selected as the strongest experimental candidate, combining the best locked-test discrimination (MCC 0.8574) with zero false positives on both benign holdouts (Tables 5-4 and 5-5).")
emit("Table 5-4: .NET model candidates - locked-test comparison (n = 2,380; 189 malicious)", TCAP)
emit_table([
    ["Model", "Schema / features", "Threshold", "FPR", "FNR", "MCC", "ROC-AUC"],
    ["Baseline dotnet v0.1.0", "PE (373)", "0.5639", "0.4897", "0.0423", "0.2534", "0.9427"],
    ["Candidate A", "PE (373)", "0.6659", "0.0347", "0.0635", "0.7911", "0.9797"],
    ["Candidate B1", "Metadata (96)", "0.0400", "0.0639", "0.0741", "0.6878", "0.9678"],
    ["Candidate B2", "Hybrid (469)", "0.0593", "0.0593", "0.0847", "0.6944", "0.9827"],
    ["Candidate C1", "Metadata (96)", "0.0139", "0.0694", "0.0635", "0.6793", "0.9704"],
    ["Candidate C2", "Hybrid (469)", "0.0553", "0.0173", "0.0794", "0.8574", "0.9863"],
])
emit("Benign-holdout generalization was then assessed separately (Table 5-5). Because zero observed false positives does not establish a true false-positive rate of zero, exact binomial (Clopper-Pearson) one-sided 95% upper bounds are reported alongside the point estimates; the two holdouts are deliberately not pooled.")
emit("Table 5-5: .NET candidate benign-holdout results (false positives flagged)", TCAP)
emit_table([
    ["Model", "Reserved NuGet holdout (n=120)", "Fresh benign holdout (n=193)"],
    ["Baseline dotnet v0.1.0", "0/120", "1/193"],
    ["Candidate A", "0/120", "0/193"],
    ["Candidate B1", "25/120", "25/193"],
    ["Candidate B2", "63/120", "73/193"],
    ["Candidate C1", "0/120", "4/193"],
    ["Candidate C2", "0/120 (95% upper bound 0.0247)", "0/193 (95% upper bound 0.0154)"],
])
emit("Before any activation discussion, Candidate C2 underwent an independent pre-activation review. It reconciled the reported 71-row discrepancy: the manifest physically contains exactly 9,959 rows (8,408 + 816 + 735), and the earlier '10,030 rows' figure was a stale first-pass build number discarded after a source-collision fix removed 71 Source-B rows - a reporting error, not a data problem (RESOLVED, gate PASS). The review verified artifact integrity by SHA-256, validated the 469-feature contract end-to-end with deterministic extraction on DLL and EXE fixtures, reproduced the frozen threshold exactly from the validation fold (Youden-J, no leakage), and reproduced the locked-test metrics from the frozen artifact (FPR 0.0173, FNR 0.0794, MCC 0.8574, AUC 0.9863). Production-routing isolation was confirmed (no registry entry, no inference path), and benign-holdout confidence intervals were recomputed. The review concluded CONDITIONAL GO: technically ready, strong benign-generalization evidence, malicious-detection generalization unverified externally, activation remaining a separately authorized decision that has not been made.")

# ---------- 5.1.6 ----------
emit("5.1.6 External Managed-Malware Evaluation (Malware-Only, Frozen Candidate C2)", "Heading 3")
emit("To address the review's 'unverified externally' condition, a bounded acquisition mission gathered 352 new-hash samples from the MalwareBazaar .NET tag and 50 from the curated Order-Of-Six-Angles (OOSA) managed-dotnet collection. Static validation confirmed 351/352 MalwareBazaar files and 33/50 OOSA files as valid managed CLR assemblies. Every file's SHA-256 was recomputed and matched against a combined 983,724-hash historical inventory with zero exact overlaps, and labels were tiered conservatively (three Tier A cross-corroborated samples, the remainder Tier B). The frozen Candidate C2 processed all 384 included samples without any extraction failure, inference failure, or abstention (Table 5-6).")
emit("Table 5-6: External managed-malware evaluation - frozen Candidate C2 (malware-only; recall with exact binomial 95% confidence intervals)", TCAP)
emit_table([
    ["Cohort / slice", "n", "TP", "FN", "Recall", "95% CI"],
    ["All included samples", "384", "300", "84", "78.1%", "73.7-82.2%"],
    ["MalwareBazaar new-hash", "351", "279", "72", "79.5%", "74.9-83.6%"],
    ["OOSA curated collection", "33", "21", "12", "63.6%", "45.1-79.6%"],
    ["Tier A (cross-corroborated)", "3", "3", "0", "100%", "29.2-100%"],
    ["Tier B (diagnostic)", "381", "297", "84", "78.0%", "73.4-82.0%"],
    ["MalwareBazaar DLL subset", "6", "5", "1", "83.3%", "35.9-99.6%"],
])
emit("Family-level analysis shows broad detection strength - RedLine 23/24, AgentTesla 23/25, SnakeKeylogger 14/14, XWorm 9/9, njRAT 11/12 - with misses concentrated in loader families (LgoogLoader 5/16, Amadey 4/12), some RAT families (Arechclient2 1/8) and small families (GCleaner 0/4, Glupteba 0/2). Because this is a malware-only evaluation, no false-positive rate, precision, specificity, or AUC is claimed for it; benign-side evidence rests exclusively on the holdout results in Section 5.1.5.")
emit("The architecture split (Table 5-7) is the most actionable finding: AMD64 recall is materially lower than I386 within the same cohort, consistent with the training corpus containing only four malicious 64-bit rows.")
emit("Table 5-7: External evaluation - I386 versus AMD64 (frozen Candidate C2)", TCAP)
emit_table([
    ["Slice", "n", "TP", "FN", "Recall", "95% CI"],
    ["MalwareBazaar I386", "299", "244", "55", "81.6%", "76.7-85.8%"],
    ["MalwareBazaar AMD64", "52", "35", "17", "67.3%", "52.9-79.7%"],
    ["OOSA I386", "28", "18", "10", "64.3%", "44.1-81.4%"],
    ["OOSA AMD64", "5", "3", "2", "60.0%", "14.7-94.7%"],
])
emit("The interpretation is deliberately conservative: the evaluation demonstrates external new-hash generalization across newly acquired managed .NET samples, but fully independent upstream malware-source validation remains unresolved. MalwareBazaar was already the provenance platform of a historical weak-tag cohort, so its new hashes form a fresh temporal cohort rather than an independent source; the OOSA collection's upstream provenance is undisclosed; and only three samples carry Tier A labels. Accordingly, Blocker A is recorded as PARTIALLY MITIGATED and Blocker B (AMD64 coverage) as IMPROVED - PRELIMINARY: 57 eligible samples exceed both the 30- and 50-sample thresholds, but the interval is wide and the cohort is dominated by a single provider.")

# ---------- 5.1.7 ----------
emit("5.1.7 Metadata-Only Corroboration (VERA and BODMAS)", "Heading 3")
emit("A final consolidation phase cross-referenced public metadata files against the 384 external samples without downloading any new binaries. VERA's label files (43,447 labelled hashes) produced one exact match: sample 954d8fcd..., previously attributed to Chaos by the MalwareBazaar signature feed, is recorded as Active ransomware with a propagated family label ('gandcrab'), strengthening one malicious label but not establishing source independence. BODMAS's metadata (57,293 family-labelled malware rows and 77,142 benign rows; 581 case-normalized families; timestamps 2007-2020) matched none of the 384 samples and showed zero malware-row overlap with the historical inventory, confirming BODMAS as the most credible future independent acquisition path (original binaries remain request-gated and were not downloaded). No prediction, metric, tier, or blocker status was changed by either pass.")
emit("Table 5-8: Candidate C2 readiness summary and remaining limitations", TCAP)
emit_table([
    ["Aspect", "Status"],
    ["Artifact integrity (SHA-256, verified before/after evaluation)", "Verified"],
    ["469-feature contract (373 PE + 96 metadata, schema ids verified)", "Verified"],
    ["Threshold reproduction (0.05529586085077469, Youden-J, no leakage)", "Reproduced exactly"],
    ["Benign holdouts (0/120, 0/193; exact-binomial upper bounds 0.0247 / 0.0154)", "Reproduced"],
    ["External malware recall (384 samples)", "78.1% (73.7-82.2%) - new-hash cohort, not fully independent"],
    ["AMD64 coverage (57 samples)", "67.3% (52.9-79.7%) - preliminary"],
    ["Runtime (~3.7 ms inference, ~710 ms extraction, ~58 MB peak memory)", "Measured, stable"],
    ["Deserialization trust boundaries", "Documented in security review"],
    ["Acquisition discipline (family cap 25 across 59 families; 17 packed OOSA files excluded)", "Bounded, disclosed"],
    ["Near-duplicate detection (TLSH/ssdeep)", "Unavailable - exact-hash deduplication only"],
    ["Independent upstream malware sources", "None established (BODMAS recommended next step)"],
    ["Registry / production state", "Unregistered, inactive, no routing path (CONDITIONAL GO preserved)"],
])

# ---------- 5.3.2 limitations ----------
# Remove the reviewed doc's duplicate limitation bullet (paras[376] repeats the
# 'Benign Macro-Enabled Corpus Absence' bullet of paras[372] almost verbatim).
dup = paras[376]
assert dup.text.strip().startswith("Benign Macro-Enabled Corpus Absence") and "template gallery" in dup.text
dup._element.getparent().remove(dup._element)
i_532_end -= 1  # list shifted by the removal
lim = [
    "No fully independent upstream malware source: the external managed-malware evaluation (384 samples) uses new hashes from a previously used provenance platform and a curated collection of undisclosed upstream origin; only three samples carry cross-corroborated (Tier A) labels. Blocker A remains partially mitigated.",
    "AMD64 malicious coverage remains preliminary: 57 eligible samples with 67.3% recall (95% CI 52.9-79.7%); the interval is wide and the cohort is dominated by a single provider. Blocker B remains open.",
]
anchor = paras[i_532_end]
for t in lim:
    p = doc.add_paragraph(t, style="List Paragraph")
    anchor._element.addnext(p._element)
    anchor = p

# ---------- 5.5 summary ----------
anchor = paras[i_55_text]
p = doc.add_paragraph("Subsequently, the .NET research line added two decisive findings: an independent pre-activation review resolved a 71-row reporting discrepancy, reproduced all frozen evidence exactly, and issued a CONDITIONAL GO decision without activating anything; and a bounded external evaluation of 384 newly acquired managed .NET malware samples measured 78.1% recall (95% CI 73.7-82.2%) for the frozen Candidate C2, with a preliminary 67.3% AMD64 estimate, leaving independent upstream-source validation as the primary unresolved blocker.", style="Normal")
anchor._element.addnext(p._element)

# ---------- Chapter 6 ----------
p = doc.add_paragraph("Building on this platform, the .NET research line developed a frozen experimental candidate (Candidate C2; 469-feature hybrid; threshold 0.05529586085077469) that passed an independent pre-activation review with a CONDITIONAL GO decision and was then evaluated on 384 newly acquired, CLR-verified managed .NET malware samples, achieving 78.1% recall (95% CI 73.7-82.2%) with zero processing failures. It remains unregistered and inactive: external generalization is demonstrated on a new-hash cohort that is not yet a fully independent upstream source, and the AMD64 estimate (57 samples, 67.3%) remains preliminary.", style="Normal")
paras[i_61_first]._element.addnext(p._element)

p = doc.add_paragraph("Frozen-Candidate External Validation Discipline: a reproducible methodology for evaluating an unchanged, hash-verified candidate against independently acquired, CLR-validated, deduplicated malware cohorts, using malware-only metrics with exact binomial confidence intervals, tiered label provenance and explicit abstention handling - together with a pre-activation review gate that keeps research results strictly separate from production capability.", style="List Paragraph")
paras[i_62_last]._element.addnext(p._element)

p = doc.add_paragraph("The subsequent .NET research campaign strengthened this assessment: the frozen Candidate C2 reached 78.1% recall (95% CI 73.7-82.2%) on 384 externally acquired managed malware samples with zero processing failures, while the pre-activation review confirmed artifact integrity, contract validity, threshold reproducibility and routing isolation. The candidate remains deliberately inactive; closing the remaining blockers requires the request-gated BODMAS acquisition and further 64-bit sampling.", style="Normal")
paras[i_concl]._element.addnext(p._element)

# ---------- References ----------
anchor = paras[i_last_ref]
refs = [
    "abuse.ch (2026) MalwareBazaar Community API documentation. Available at: https://bazaar.abuse.ch/api/ (Accessed: 15 November 2026).",
    "Agarwal, G. et al. (2025) VERA: a multi-source ransomware dataset with active/latent labels. Available at: https://github.com/garvit-agarwal-purdue/VERA-Dataset (Accessed: 15 November 2026).",
    "Ke, G., Meng, Q., Finley, T., Wang, T., Chen, W., Ma, W., Ye, Q. and Liu, T.-Y. (2017) 'LightGBM: a highly efficient gradient boosting decision tree', Advances in Neural Information Processing Systems, 30.",
    "Thabit, H., Ahmad, R., Abdullah, A., Abualkishik, A. Z. and Alwan, A. A. (2025) 'Detecting malicious .NET executables using extracted methods names', AI, 6(2), 20. DOI: 10.3390/ai6020020.",
    "Yang, L. et al. (2021) 'BODMAS: an open dataset for learning based temporal analysis of PE malware', in Proceedings of the IEEE International Conference on Data Science and Advanced Analytics (DSAA). DOI: 10.1109/DSAA53316.2021.9564084.",
]
for r in refs:
    p = doc.add_paragraph(r, style="EndNote Bibliography")
    anchor._element.addnext(p._element)
    anchor = p

# ---------- Arabic summary addition ----------
p = doc.add_paragraph("وفي المرحلة النهائية من المشروع، تم بناء مرشح تجريبي ثابت لاكتشاف برمجيات .NET الخبيثة (469 ميزة، عتبة مجمدة) وتقييمه على 384 عينة خبيثة جديدة مُتحقق منها بنيوياً بدون أي تداخل تاريخي، حيث بلغ معدل الكشف 78.1% (فترة ثقة 95%: 73.7-82.2%) دون أي فشل في المعالجة، مع نتيجة أولية أضعف لعينات AMD64 (67.3% من 57 عينة). يبقى المرشح غير مُسجّل وغير مُفعّل في النظام الإنتاجي، وتبقى مصادر البرمجيات الخبيثة المستقلة تماماً والتعلم الآلي للأنظمة ذات 64-بت مجالاً مفتوحاً للعمل المستقبلي.", style="Normal")
paras[i_arabic_end]._element.addnext(p._element)

# ---------- Table 5-2: add Candidate C2 row ----------
t52 = doc.tables[17]
row = t52.add_row()
vals = ["Candidate C2 v0.1.0 (experimental)", "PE (.NET managed subtype)", "6c1f6f39b9a4888a...", "469 (373+96)", "0.0553", "No", "Yes (research only)"]
for ci, v in enumerate(vals):
    row.cells[ci].text = v

doc.save(str(DST))
print("saved", DST)
