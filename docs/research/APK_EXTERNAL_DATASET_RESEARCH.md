# APK External Dataset Research

**Status:** complete  
**Date:** 2026-11-04  
**Phase:** Android APK dedicated candidate program — External validation dataset research

---

## 1. Objective

Investigate alternative Android APK datasets for external validation of the dedicated APK malware detection candidate (`apk_candidate_v0.1.0`). The goal is to find legally downloadable raw APK binaries with trustworthy labels that can be used for independent evaluation.

## 2. Datasets Investigated

Six datasets were investigated as potential external validation sources:

| Dataset | Source | Static APKs | Labels | Access | Status |
|---|---|---|---|---|---|
| CCCS-CIC-AndMal-2020 | UNB CIC | Yes (gated) | Yes | Form submission required | BLOCKED |
| KronoDroid | GitHub | Yes | Yes | Repo not found | NOT FOUND |
| Heriot-Watt | Dropbox | Unknown | Yes | Dropbox link | NO RAW APKS FOUND |
| Drebin | mlsec.org | Yes | Yes | Email request required | BLOCKED |
| AndroOBFS | IIT Kanpur | Unknown | Yes | Domain not resolve | NOT FOUND |
| AndroZoo | AndroZoo API | Yes | Yes | API key required | NOT AUTHORIZED |

---

## 3. Detailed Findings by Dataset

### Dataset A: CCCS-CIC-AndMal-2020 (Primary Candidate)

**Publisher:** Canadian Institute for Cybersecurity (CIC) / UNB  
**Official Page:** https://www.unb.ca/cic/datasets/andmal2020.html  
**Download Portal:** https://cicresearch.ca/CICDataset/CICAndMal2020/

**Advertised Contents:**
- 200,000 benign + 200,000 malware = 400,000 Android apps
- 14 malware categories, 191 malware families
- VirusTotal consensus labeling (70% AV agreement)
- Raw APK binaries + static + dynamic features
- Collection period: malware captured 2019–2020

**Access Requirements:**
- Application form required (first name, last name, email, institution, job title, country)
- **Cannot download without filling form**
- Form submission required before download link is provided

**Status:** BLOCKED — Form submission required. Cannot download without filling personal/institutional information, which is not authorized.

---

### Dataset B: KronoDroid

**Source:** Research paper (arXiv / conference paper)  
**Authors:** Unknown researchers  
**Publisher:** Unknown (possibly research lab)

**Claimed Contents:**
- Android malware and benign apps
- Multiple malware families
- Collection period: 2010–2020 (approx.)
- Multiple timestamps per sample

**Investigation Results:**
- GitHub repository not found at common names (kronodroid/kronodroid, alejandro-welk/kronodroid, clamor-project/kronodroid, etc.)
- GitHub API rate limited (403)
- GitHub web search rate limited (429)
- No official download link found
- No raw APK binaries located

**Status:** NOT FOUND — Could not locate the KronoDroid dataset repository or download page.

---

### Dataset C: Heriot-Watt Android Dataset

**Publisher:** Heriot-Watt University  
**Official Link:** https://www.dropbox.com/scl/fo/js2kra4l7yang2bd1a3a9/AEALOY1s94gqXWJ6M4ZI9S4?dl=0&rlkey=4qaj9uohg3hz5bzxhsaq5ttox  
**Collection Period:** 2019–2021  
**Labeling:** VirusTotal-based (VT consensus)

**Investigation:**
- Dropbox folder page loads successfully (HTTP 200)
- Page contains file listing but no `.apk` files found
- Dropbox folder page requires JavaScript to load file listing
- No direct download links for raw APK binaries found

**Status:** NO RAW APKS — Dropbox page loads but contains no `.apk` files. Only folder listing page returned.

---

### Dataset D: Drebin

**Publisher:** University of Bonn / mmsec.org  
**Official Page:** https://drebin.mlsec.org/  
**Collection Period:** August 2010 – October 2012  
**Malware Families:** 179 families  
**Total Samples:** 5,560 APKs

**Access Conditions:**
- Email request required: `drebin@mlsec.org`
- Must state name and research scope
- Download link sent via email after approval

**Investigation:**
- mlsec.org page loads successfully (HTTP 200)
- Page confirms dataset exists with 5,560 malware samples from 179 families
- Collection period: August 2010 – October 2012
- Download requires email request to drebin@mlsec.org

**Status:** BLOCKED — Requires email request to drebin@mlsec.org. Cannot download without owner approval.

---

### Dataset E: AndroOBFS

**Publisher:** IIT Kanpur  
**Official Page:** https://androobfs.iitk.ac.in/

**Investigation:**
- Domain does not resolve (DNS failure: `getaddrinfo failed`)
- Repository not accessible

**Status:** NOT FOUND — Domain does not resolve.

---

### Dataset F: AndroZoo

**Publisher:** University of Luxembourg  
**Official Page:** https://androzoo.uni.lu/  
**API Documentation:** https://androzoo.uni.lu/api_doc

**Access Conditions:**
- Application by email to `androzoo@uni.lu` required
- Institutional commitment required
- Personal API key, no sharing
- Key auto-expires after 6 months
- Max 500,000 APK downloads per key per 6 months
- No commercial use, no redistribution without consent

**Status:** NOT AUTHORIZED — Requires API key application and institutional commitment. Not authorized for this project context.

---

## 4. Summary of Findings

| Dataset | Raw APKs Available | License | Access Method | Status |
|---|---|---|---|---|
| CCCS-CIC-AndMal-2020 | Yes (via form) | Publisher terms | Web form + personal API key | BLOCKED — Form submission required |
| KronoDroid | Unknown | Unknown | GitHub (not found) | NOT FOUND |
| Heriot-Watt | No (Dropbox folder, no APKs) | Unknown | Dropbox link | NO RAW APKS |
| Drebin | Yes (via email) | Research | Email request | BLOCKED — Email required |
| AndroOBFS | Unknown | Unknown | IIT Kanpur | DOMAIN NOT FOUND |
| AndroZoo | Yes (via API) | Restrictive | API key | NOT AUTHORIZED |

**Conclusion:** None of the six candidate datasets provide raw APK binaries that can be legally downloaded without owner approval, institutional commitment, or form submission. The only externally available static feature matrices are pre-extracted CSVs (Droidware, AndroMD), which cannot be used with the LAMDA static feature extraction pipeline that requires raw APK binaries as input.

**Recommendation:** The dedicated APK candidate model cannot be externally validated using raw APK binaries from external sources at this time. External validation would require:
1. Owner approval to submit the CICMalDroid-2020 access form
2. Owner approval to email Drebin for dataset access
3. Owner approval to apply for AndroZoo API key

All three options require owner authorization before proceeding.
