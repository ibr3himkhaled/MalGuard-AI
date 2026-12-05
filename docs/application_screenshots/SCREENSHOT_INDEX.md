# MalGuard Application Screenshot Index

**Package:** MalGuard Application Screenshots  
**Captured:** 2026-11-22  
**Application:** http://127.0.0.1:8010 (FastAPI + built React console)  
**Primary viewport:** 1920x1080  
**Total screenshots:** 88  
**Evidence:** every PNG is a screenshot of the running application; no mockups or fabricated analysis results.

The package documents the implemented GUI route-by-route, including the transient upload states, the four stored verdict outcomes (benign, malicious, inconclusive, failed), report-only and enforced ML states, model comparison and verification panels, security-intelligence status, error pages, theme/account/sidebar controls, and tablet/mobile layouts.

See `APPLICATION_COVERAGE.md` for the feature matrix, known gaps, and observed UI defects, and `SCREENSHOT_MANIFEST.json` for SHA-256 hashes and exact capture metadata.

## Contents

- [Authentication](#authentication) — 5 screenshots
- [Dashboard](#dashboard) — 2 screenshots
- [File upload](#file-upload) — 7 screenshots
- [Analysis results](#analysis-results) — 14 screenshots
- [Verdict states](#verdict-states) — 12 screenshots
- [Machine learning](#machine-learning) — 17 screenshots
- [Security intelligence](#security-intelligence) — 3 screenshots
- [Reports](#reports) — 7 screenshots
- [Settings and configuration](#settings-and-configuration) — 3 screenshots
- [Other features](#other-features) — 5 screenshots
- [Responsive layouts](#responsive-layouts) — 13 screenshots

## Authentication

Folder: `01_Authentication/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| AUTH-01 | `01_Authentication/01_login_default.png` | `/login` | Sign-in screen with the animated cyber background and the secure-access panel. | 1920x1080 | Unauthenticated visitor; empty sign-in form |
| AUTH-02 | `01_Authentication/02_login_validation_errors.png` | `/login` | Empty sign-in submission showing inline username and password validation errors. | 1920x1080 | Client-side validation after an empty submit |
| AUTH-03 | `01_Authentication/03_login_invalid_credentials.png` | `/login` | Server rejection shown as 'Invalid username or password' after a wrong passphrase. | 1920x1080 | Rejected sign-in attempt |
| AUTH-04 | `01_Authentication/04_signup_setup_complete.png` | `/signup` | Sign-up route reporting that first-run setup is already complete and no new account can be created. | 1920x1080 | Setup already complete; the first-run form is closed |
| AUTH-05 | `01_Authentication/05_login_reduced_motion.png` | `/login` | Sign-in screen under prefers-reduced-motion: reduce; the animated background is replaced by its static fallback. | 1920x1080 | Reduced-motion operating-system preference |

## Dashboard

Folder: `02_Dashboard/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| DASH-01 | `02_Dashboard/01_overview_top.png` | `/dashboard` | Threat overview: total analyses, verdict distribution, signal-history trend, and risk distribution. | 1920x1080 | 427 stored analyses across the demo fixture |
| DASH-02 | `02_Dashboard/02_overview_recent_analyses.png` | `/dashboard` | Lower overview: daily trend table, risk-level table, and the ten most recent analyses with verdict, risk, and confidence. | 1920x1080 | 427 stored analyses across the demo fixture |

## File upload

Folder: `03_File_Upload/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| UPL-01 | `03_File_Upload/01_upload_formats.png` | `/dashboard/upload` | Upload page top: supported formats with static-analysis availability, ML scoring state, selected model, and enforcement. | 1920x1080 | Capability contract loaded from the running service |
| UPL-02 | `03_File_Upload/02_upload_dropzone.png` | `/dashboard/upload` | File-selection panel with the drag-and-drop zone, browse control, and 200 MB size limit. | 1920x1080 | No file selected |
| UPL-03 | `03_File_Upload/03_upload_file_selected.png` | `/dashboard/upload` | Safe demo PE fixture selected, showing filename, size, and the enabled Analyze file action. The model later returned a malicious verdict. | 1920x1080 | Safe repository fixture demo_win64_native.exe selected |
| UPL-04 | `03_File_Upload/04_upload_processing.png` | `/dashboard/upload` | Transient processing state while the uploaded file is analyzed; the page reports that analysis is in progress. | 1920x1080 | Analysis in progress for the safe PE fixture |
| UPL-05 | `03_File_Upload/05_upload_complete.png` | `/dashboard/upload` | Completed upload with the Open analysis link to the generated investigation. | 1920x1080 | Safe PE fixture analyzed successfully |
| UPL-06 | `03_File_Upload/06_upload_automatic_ml_decision.png` | `/dashboard/upload` | Automatic ML decision for the uploaded PE: detected type, resolved route, selected win64_candidate v0.3.0, insufficient evaluation evidence, scored status, and full enforcement. | 1920x1080 | Safe PE fixture analyzed successfully; automatic route and model selection |
| UPL-07 | `03_File_Upload/07_upload_unsupported_file.png` | `/dashboard/upload` | Unsupported .txt upload rejected with 'Unsupported file type: .txt' and a Retry action; the queued panel remains visible. | 1920x1080 | Unsupported .txt upload |

## Analysis results

Folder: `04_Analysis_Results/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| RES-MAL-01 | `04_Analysis_Results/01_malicious_top.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | Malicious PE analysis, upper viewport: verdict hero, verdict and risk, identity, ML status, static findings, and top features. | 1920x1080 | Enforced PE model signal; malicious verdict (verdict: malicious) |
| RES-MAL-02 | `04_Analysis_Results/02_malicious_bottom.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | Malicious PE analysis, lower viewport: ML status, explanation state, and the evidence record with four not-recorded integrations. | 1920x1080 | Enforced PE model signal; malicious verdict (verdict: malicious) |
| RES-BEN-01 | `04_Analysis_Results/01_benign_top.png` | `/dashboard/analysis/230deedf-c840-4c49-803b-b21595457612` | Benign PE analysis, upper viewport: verdict hero, verdict and risk, identity, ML status, static findings, and top features. | 1920x1080 | Enforced PE model signal; benign verdict (verdict: benign) |
| RES-BEN-02 | `04_Analysis_Results/02_benign_bottom.png` | `/dashboard/analysis/230deedf-c840-4c49-803b-b21595457612` | Benign PE analysis, lower viewport: ML status, explanation state, and the evidence record with not-recorded integrations. | 1920x1080 | Enforced PE model signal; benign verdict (verdict: benign) |
| RES-PDF-01 | `04_Analysis_Results/01_pdf_report_only_top.png` | `/dashboard/analysis/cbc44c71-95af-4a71-98f9-558d2cb91eb4` | PDF analysis, upper viewport: benign verdict, low risk, report-only PDF model, static findings, and top features. | 1920x1080 | Report-only PDF model; benign verdict (verdict: benign) |
| RES-PDF-02 | `04_Analysis_Results/02_pdf_report_only_scroll_02.png` | `/dashboard/analysis/cbc44c71-95af-4a71-98f9-558d2cb91eb4` | PDF analysis, middle viewport: report-only ML status, verified SHAP explanation, and the evidence record. | 1920x1080 | Report-only PDF model; verified local explanation (verdict: benign) |
| RES-PDF-03 | `04_Analysis_Results/03_pdf_report_only_bottom.png` | `/dashboard/analysis/cbc44c71-95af-4a71-98f9-558d2cb91eb4` | PDF analysis, bottom viewport: signed SHAP contributions that reconstruct the prediction. | 1920x1080 | Report-only PDF model; verified local explanation (verdict: benign) |
| RES-DOCX-01 | `04_Analysis_Results/01_docx_report_only_top.png` | `/dashboard/analysis/8eafd6fb-0664-4ffc-ae68-3d3c2e9e50a6` | OOXML analysis, upper viewport: benign verdict, low risk, report-only DOCX model, static findings, and top features. | 1920x1080 | Report-only OOXML model; benign verdict (verdict: benign) |
| RES-DOCX-02 | `04_Analysis_Results/02_docx_report_only_scroll_02.png` | `/dashboard/analysis/8eafd6fb-0664-4ffc-ae68-3d3c2e9e50a6` | OOXML analysis, middle viewport: report-only ML status, verified local explanation, and the evidence record. | 1920x1080 | Report-only OOXML model; verified local explanation (verdict: benign) |
| RES-DOCX-03 | `04_Analysis_Results/03_docx_report_only_bottom.png` | `/dashboard/analysis/8eafd6fb-0664-4ffc-ae68-3d3c2e9e50a6` | OOXML analysis, bottom viewport: signed SHAP contributions that reconstruct the prediction. | 1920x1080 | Report-only OOXML model; verified local explanation (verdict: benign) |
| RES-INC-01 | `04_Analysis_Results/01_inconclusive_top.png` | `/dashboard/analysis/seed-0014-2bf6e861` | Inconclusive analysis, upper viewport: no score, inconclusive risk, declined ML status, static findings, and top features not recorded. | 1920x1080 | Completed analysis with no compatible model verdict (verdict: inconclusive) |
| RES-INC-02 | `04_Analysis_Results/02_inconclusive_bottom.png` | `/dashboard/analysis/seed-0014-2bf6e861` | Inconclusive analysis, lower viewport: identity, declined ML status, unavailable explanation state, and the not-recorded evidence record. | 1920x1080 | Completed analysis with no compatible model verdict (verdict: inconclusive) |
| RES-FAIL-01 | `04_Analysis_Results/01_failed_top.png` | `/dashboard/analysis/seed-0024-39b53496` | Failed analysis, upper viewport: failed verdict, no score, declined ML status, static findings, and top features not recorded. | 1920x1080 | Analysis engine failure (verdict: failed) |
| RES-FAIL-02 | `04_Analysis_Results/02_failed_bottom.png` | `/dashboard/analysis/seed-0024-39b53496` | Failed analysis, lower viewport: identity, declined ML status, unavailable explanation state, and the not-recorded evidence record. | 1920x1080 | Analysis engine failure (verdict: failed) |

## Verdict states

Folder: `05_Verdict_States/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| VER-01 | `05_Verdict_States/01_malicious_verdict_card.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | Malicious verdict card: high risk, score 51.7, 99.8% model confidence from win64_candidate, fingerprint, and timestamp. | element crop 1648x134 | Enforced PE model signal; malicious verdict (verdict: malicious) |
| VER-02 | `05_Verdict_States/02_malicious_ml_status.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | ML status for the malicious PE: scored win64_candidate v0.3.0, full enforcement, and 99.8% confidence. | element crop 539x260 | Enforced PE model signal; malicious verdict (verdict: malicious) |
| VER-03 | `05_Verdict_States/03_local_explanation_no_contributions.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | PE explanation state: state local, method none, zero total contribution, verified false, and zero omitted features. | element crop 539x491 | PE model without per-prediction contributions (verdict: malicious) |
| VER-04 | `05_Verdict_States/04_evidence_record_unavailable.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | Evidence record showing Security intelligence, Decision trace, Feature diagnostics, and Consistency report as not recorded. | 1920x1080 | No persisted evidence payloads for this analysis (verdict: malicious) |
| VER-05 | `05_Verdict_States/05_benign_verdict_card.png` | `/dashboard/analysis/230deedf-c840-4c49-803b-b21595457612` | Benign verdict card: medium risk, score 28.5, 0.0% model confidence from win64_candidate, fingerprint, and timestamp. | element crop 1648x134 | Enforced PE model signal; benign verdict (verdict: benign) |
| VER-06A | `05_Verdict_States/06_verified_shap_explanation_01.png` | `/dashboard/analysis/cbc44c71-95af-4a71-98f9-558d2cb91eb4` | Verified SHAP explanation, part 1: local state, base value -0.0678, total contribution -0.5614, additivity error 3.08e-7, method shap, verified true, and 139 omitted features. | 1920x1080 | Report-only PDF model with a verified local explanation (verdict: benign) |
| VER-06B | `05_Verdict_States/06_verified_shap_explanation_02.png` | `/dashboard/analysis/cbc44c71-95af-4a71-98f9-558d2cb91eb4` | Verified SHAP explanation, part 2: signed feature contributions that reconstruct the PDF prediction. | 1920x1080 | Report-only PDF model with a verified local explanation (verdict: benign) |
| VER-07 | `05_Verdict_States/07_report_only_enforcement.png` | `/dashboard/analysis/8eafd6fb-0664-4ffc-ae68-3d3c2e9e50a6` | Report-only enforcement for the DOCX analysis: docx_candidate v0.1.0, 0.1% confidence, score recorded but not enforced. | element crop 539x260 | Report-only OOXML model (verdict: benign) |
| VER-08 | `05_Verdict_States/08_inconclusive_verdict_card.png` | `/dashboard/analysis/seed-0014-2bf6e861` | Inconclusive verdict card: no score, inconclusive risk, no model, fingerprint, and timestamp. | element crop 1648x134 | Completed but unscored analysis (verdict: inconclusive) |
| VER-09 | `05_Verdict_States/09_inconclusive_ml_declined.png` | `/dashboard/analysis/seed-0014-2bf6e861` | Declined ML status for the inconclusive record: no executed candidate, no capability record, and the not-validated warning. The enforcement label still reads Enforced, observed as-is. | element crop 539x315 | No compatible model verdict (verdict: inconclusive) |
| VER-10 | `05_Verdict_States/10_explanation_unavailable.png` | `/dashboard/analysis/seed-0014-2bf6e861` | Explanation state unavailable, with the reason that no ML result was produced for the analysis. | element crop 539x174 | No ML result to explain (verdict: inconclusive) |
| VER-11 | `05_Verdict_States/11_failed_verdict_card.png` | `/dashboard/analysis/seed-0024-39b53496` | Failed verdict card: failed status, no score, inconclusive risk, no model, fingerprint, and timestamp. | element crop 1648x134 | Analysis engine failure (verdict: failed) |

## Machine learning

Folder: `06_Machine_Learning/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| ML-01 | `06_Machine_Learning/01_models_top.png` | `/dashboard/models` | Models page top: ML overview counts, selection distribution and quality, automatic workflow, and the start of the production-route table. | 1920x1080 | System-wide automatic model selection; no upload |
| ML-02 | `06_Machine_Learning/02_models_overview_lower.png` | `/dashboard/models` | Production-route table, lower portion: route, file type, selected algorithm, selection status, explanation, and Compare action. | 1920x1080 | 18 production routes; selected-family and quality evidence |
| ML-03 | `06_Machine_Learning/03_models_no_route_selected.png` | `/dashboard/models` | Empty comparison area before a route is chosen, followed by the start of the verification and health table. | 1920x1080 | No route selected for comparison |
| ML-04 | `06_Machine_Learning/04_models_verification.png` | `/dashboard/models` | Verification and health table: artifact presence, load, schema match, inference, verification, and failure details per route and family. | 1920x1080 | 54 route x family verification records |
| ML-05 | `06_Machine_Learning/05_models_advanced_models.png` | `/dashboard/models` | End of the verification table and the collapsed Advanced Model Details list for every route. | 1920x1080 | Advanced details collapsed |
| ML-06 | `06_Machine_Learning/06_models_bottom.png` | `/dashboard/models` | Remaining advanced detail disclosures and the Legacy Models section with reference-only baselines. | 1920x1080 | Legacy baselines and other algorithms |
| ML-07 | `06_Machine_Learning/07_automatic_route_selection.png` | `/dashboard/models` | Automatic Route Selection table with one row per production route, selected algorithm, selection status, explanation, and Compare action. | 1920x1080 | 18 production routes |
| ML-08 | `06_Machine_Learning/08_compare_pe_families.png` | `/dashboard/models` | PE route comparison: Random Forest, XGBoost, and LightGBM cards with candidate identity, training, validation, artifact, load, schema, inference, verification, metrics, dataset, split, comparison, and gate limits. | 1920x1080 | PE route; XGBoost selected; insufficient comparable evidence |
| ML-09 | `06_Machine_Learning/09_compare_pe_families_lower.png` | `/dashboard/models` | Lower portion of the PE comparison: false-positive rate, precision, AUC, sample counts, dataset and split fingerprints, comparison status, and gate limits. | 1920x1080 | PE route; XGBoost selected; insufficient comparable evidence |
| ML-10 | `06_Machine_Learning/10_compare_degraded_docm.png` | `/dashboard/models` | Degraded DOCM comparison: no candidate passed quality requirements; the selected candidate is report-only and the family cards expose failing gates. | 1920x1080 | DOCM route degraded; report-only provisional selection |
| ML-11 | `06_Machine_Learning/11_compare_degraded_docm_lower.png` | `/dashboard/models` | Lower portion of the degraded DOCM comparison with metrics and explicit gate failures, including a validation false-positive rate of 1.0 against the allowed 0.20. | 1920x1080 | DOCM route degraded; report-only provisional selection |
| ML-12 | `06_Machine_Learning/12_verification_health_top.png` | `/dashboard/models` | Verification and health table, top: PE, PDF, ELF, MSI, and legacy-office records. | 1920x1080 | 54 route x family verification records |
| ML-13 | `06_Machine_Learning/13_verification_health_middle.png` | `/dashboard/models` | Verification and health table, middle: legacy and OOXML route families. | 1920x1080 | 54 route x family verification records |
| ML-14 | `06_Machine_Learning/14_verification_health_lower.png` | `/dashboard/models` | Verification and health table, bottom: archive, gzip, and Win64 records. | 1920x1080 | 54 route x family verification records |
| ML-15 | `06_Machine_Learning/15_advanced_details_expanded.png` | `/dashboard/models` | Advanced model details expanded for DOCM: selected candidate ID, selection reason, failed gates, policy, selection timestamp, and per-family provenance. | 1920x1080 | DOCM advanced details expanded |
| ML-16 | `06_Machine_Learning/16_advanced_details_provenance.png` | `/dashboard/models` | Lower portion of expanded DOCM details: artifact SHA-256, schema hash, dataset and split fingerprints, historical version count, limitations, and diagnostics. | 1920x1080 | DOCM advanced details expanded |
| ML-17 | `06_Machine_Learning/17_legacy_models.png` | `/dashboard/models` | Legacy Models: reference baselines and non-primary algorithms retained for comparison only and never selected as production winners. | 1920x1080 | Legacy baselines and other algorithms |

## Security intelligence

Folder: `07_Security_Intelligence/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| SEC-01 | `07_Security_Intelligence/01_about_security_intelligence.png` | `/dashboard/about` | Security intelligence section of the About page: MISP configured No, MISP enabled No, and the no-live-query explanation. | 1920x1080 | MISP not configured and not enabled |
| SEC-02 | `07_Security_Intelligence/02_misp_configuration_status.png` | `/dashboard/about` | Close-up of the MISP configuration status block on the About page. | element crop 1648x113 | MISP not configured and not enabled |
| SEC-03 | `07_Security_Intelligence/03_security_intelligence_not_recorded.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | Analysis evidence indicator showing that security-intelligence enrichment is not recorded for the analysis. | element crop 1094x46 | No persisted security-intelligence payload (verdict: malicious) |

## Reports

Folder: `08_Reports/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| REP-01 | `08_Reports/01_reports_overview.png` | `/dashboard/reports` | Reports page: server-side search and filters, verdict tallies, and the analysis records table. | 1920x1080 | All 427 stored analyses |
| REP-02 | `08_Reports/02_reports_records.png` | `/dashboard/reports` | Analysis records table: verdict badges, risk scores, timestamps, view links, PDF actions, and pagination. | 1920x1080 | All 427 stored analyses |
| REP-03 | `08_Reports/03_reports_filtered_malicious.png` | `/dashboard/reports?verdict=malicious` | Server-side verdict filter applied to malicious analyses, with the verdict tally panel and filtered table. | 1920x1080 | Verdict filter: malicious |
| REP-04 | `08_Reports/04_reports_filtered_records.png` | `/dashboard/reports?verdict=malicious` | Filtered records table for malicious analyses. | 1920x1080 | Verdict filter: malicious |
| REP-05 | `08_Reports/05_reports_no_matches.png` | `/dashboard/reports?search=zzzz-no-such-file` | Empty filtered result with the clear-filters recovery action. | 1920x1080 | Search with no matching analyses |
| REP-06 | `08_Reports/06_reports_page_2.png` | `/dashboard/reports?page=2` | Second page of analysis records with the pagination control. | 1920x1080 | Pagination page 2 |
| REP-07 | `08_Reports/07_history_overview.png` | `/dashboard/history` | History view: the same server-side records table presented as the complete analysis history. | 1920x1080 | All 427 stored analyses |

## Settings and configuration

Folder: `09_Settings_and_Configuration/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| SET-01 | `09_Settings_and_Configuration/01_theme_light_overview.png` | `/dashboard` | Light theme applied from the header theme control; this and the account/sidebar controls are the only configuration surfaces in the GUI. | 1920x1080 | Light theme toggled from the header |
| SET-02 | `09_Settings_and_Configuration/02_account_menu.png` | `/dashboard` | Account menu showing the signed-in username, administrator role, and sign-out action. There is no user-management or settings page. | 1920x1080 | browser-admin session |
| SET-03 | `09_Settings_and_Configuration/03_sidebar_collapsed.png` | `/dashboard` | Collapsed navigation rail, toggled from the header and persisted in local storage. | 1920x1080 | Sidebar collapsed from the header |

## Other features

Folder: `10_Other_Features/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| OTH-01 | `10_Other_Features/01_analysis_not_found.png` | `/dashboard/analysis/does-not-exist` | Analysis-detail error state for an unknown analysis ID, with the server message and a retry action. | 1920x1080 | Unknown analysis ID |
| OTH-02 | `10_Other_Features/02_about_top.png` | `/dashboard/about` | About page top: service architecture, runtime values, and the three algorithm families with route and candidate counts. | 1920x1080 | Runtime capability and provenance information |
| OTH-03 | `10_Other_Features/03_about_middle.png` | `/dashboard/about` | About page middle: route architecture table with selected candidate, algorithm, enforcement, and selection status. | 1920x1080 | Runtime route and selection provenance |
| OTH-04 | `10_Other_Features/04_about_bottom.png` | `/dashboard/about` | About page bottom: format capabilities, performance evidence with unprovenance markers, and security intelligence. | 1920x1080 | Capability contract and withheld performance evidence |
| OTH-05 | `10_Other_Features/05_not_found_404.png` | `/dashboard/route-that-does-not-exist` | Client-side 404 page for an unknown console route, with a return link to the overview. | 1920x1080 | Unknown client-side route; deep links to unknown paths are answered by the API with Not Found |

## Responsive layouts

Folder: `11_Responsive_Layouts/`

| ID | File | Route | Description | Viewport | Scenario / verdict |
| --- | --- | --- | --- | --- | --- |
| RESP-01 | `11_Responsive_Layouts/01_dashboard_tablet_820x1180.png` | `/dashboard` | Threat overview at tablet portrait width 820x1180, with the navigation rail replaced by the header menu control. | 820x1180 | 427 stored analyses across the demo fixture |
| RESP-02 | `11_Responsive_Layouts/02_dashboard_mobile_390x844.png` | `/dashboard` | Threat overview at mobile width 390x844. | 390x844 | 427 stored analyses across the demo fixture |
| RESP-03 | `11_Responsive_Layouts/03_mobile_navigation_drawer.png` | `/dashboard` | Mobile navigation drawer opened from the header, showing every workspace route and the system status block. | 390x844 | Mobile navigation open |
| RESP-04 | `11_Responsive_Layouts/04_upload_mobile_390x844.png` | `/dashboard/upload` | Upload page at mobile width 390x844. The formats table is horizontally scrollable. | 390x844 | No file selected |
| RESP-05 | `11_Responsive_Layouts/05_models_tablet_1366x1024.png` | `/dashboard/models` | Automatic ML selection at tablet landscape width 1366x1024; the production-route table fits without horizontal clipping. | 1366x1024 | System-wide model selection |
| RESP-06 | `11_Responsive_Layouts/06_models_mobile_390x844.png` | `/dashboard/models` | Automatic ML selection at mobile width 390x844. | 390x844 | System-wide model selection |
| RESP-07 | `11_Responsive_Layouts/07_analysis_mobile_390x844.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | Malicious analysis detail at mobile width 390x844. | 390x844 | Malicious PE verdict (verdict: malicious) |
| RESP-08 | `11_Responsive_Layouts/08_reports_mobile_390x844.png` | `/dashboard/reports` | Reports page at mobile width 390x844, showing filters and verdict tallies above the records table. | 390x844 | All 427 stored analyses |
| RESP-09 | `11_Responsive_Layouts/09_login_mobile_390x844.png` | `/login` | Sign-in screen at mobile width 390x844. | 390x844 | Unauthenticated visitor |
| RESP-10 | `11_Responsive_Layouts/10_login_tablet_820x1180.png` | `/login` | Sign-in screen at tablet portrait width 820x1180. | 820x1180 | Unauthenticated visitor |
| RESP-11 | `11_Responsive_Layouts/11_upload_tablet_820x1180.png` | `/dashboard/upload` | Upload page at tablet portrait width 820x1180; format names wrap and all coverage columns remain visible. | 820x1180 | No file selected |
| RESP-12 | `11_Responsive_Layouts/12_analysis_tablet_820x1180.png` | `/dashboard/analysis/85be6fe3-148e-46cb-b5cf-197d26aed985` | Malicious analysis detail at tablet portrait width 820x1180. | 820x1180 | Malicious PE verdict (verdict: malicious) |
| RESP-13 | `11_Responsive_Layouts/13_reports_tablet_1366x1024.png` | `/dashboard/reports` | Reports page at tablet landscape width 1366x1024; filters, verdict tallies, and the records table are visible. Header labels are concatenated because of the malformed header row described in the coverage notes. | 1366x1024 | All 427 stored analyses |

## Integrity

SHA-256 values for every file are in `SCREENSHOT_MANIFEST.json`. The manifest also records width, height, byte size, capture timestamp, source URL, and evidence classification.
