# 1Mobile Archive Audit — `APK_REAL_DATASET_1MOBILE_AUDIT.md`

**Status:** ARCHIVES VERIFIED — CONTAIN NO APK BINARIES (DYNAMIC SYSCALL TRACES ONLY)
**Date:** 2026-11-06
**Scope:** experimental APK pipeline only; production untouched

## Archive Files Inspected

| Archive | Size (bytes) | Entries | APKs | CSVs | Other |
|---|---|---|---|---|---|
| `malware_apks_1mobile.zip` | 779,694,925 | 2,303 | **0** | 2,302 | 1 (directory) |
| `normal_apks_1mobile.zip` | 669,521,087 | 2,645 | **0** | 2,644 | 1 (directory) |

## Critical Finding

**Neither archive contains any APK binary.** Every content entry is a CSV named with a valid 64-hex SHA-256 identifier, e.g. `malware_apks_1mobile/967f30880fd0f84cd38f61c6f36e38caeb7d56091015c8bf266a4b8c1ef848ee.csv`.

The CSV content is **kernel-level syscall traces** (Falco/Tracee runtime event logs). Header, verbatim from the archives:

```
,timestamp,threadStartTime,processorId,processId,cgroupId,threadId,...,
processName,hostName,container,kubernetes,eventId,eventName,...,syscall,...
```

Sample characterization (full file streaming read):

| Sample | Rows | Top events |
|---|---|---|
| malware `967f3088…` | 4,817 | recvfrom (1,247), sendto (680), ioctl (503), epoll_pwait, futex, write, getuid, read … |
| benign `004c35e9…` | 896 | recvfrom (246), epoll_pwait (113), sendto (108), write, read, ioctl, dup … |

These are the MaDroid dataset's **dynamic runtime traces**, not the AndroidPackage binaries. The MaDroid Zenodo record (DOI 10.5281/zenodo.7997398) publishes this representation; raw APK binaries are not part of these archives.

## Inventory Quality Metrics (real, measured)

- Valid 64-hex filenames: **2,302/2,302** and **2,644/2,644** (100%).
- Duplicate SHA-256 names within archive: **0 / 0**.
- Name overlap between archives: **0**.
- CRC spot-check (first 40 + last 40 entries per archive): **0 failures**.
- Uncompressed totals: 18.96 GB (malware), 17.22 GB (benign).
- Entry sizes: 2,607–153,912,743 B (malware); 1,245–292,133,869 B (benign).

## Identity and Label Cross-Checks Against LAMDA

Using the LAMDA dataset sample hashes as an identity key:

| Archive | Names found in LAMDA dataset | Label conflicts vs LAMDA |
|---|---|---|
| malware | **713 / 2,302** | **0** (LAMDA also labels these malware) |
| benign | **237 / 2,644** | **0** (LAMDA also labels these benign) |

- Cross-archive duplicates: **0** → no quarantined conflicts.
- This confirms the CSV filenames are genuine MaDroid sample identities and are **consistent** with LAMDA labels where they overlap; no label-conflict quarantine list exists.

## Provisional Labels

- Archive-name-derived labels (malware/benign by source ZIP) remain **provisional**. They are *consistent* with LAMDA on all 950 overlapping identities, but no independent ground-truth verification of the other 3,996 samples is possible without APK binaries.

## Consequences for the Planned Workflow

1. **LAMDA static feature extraction is impossible** — apktool requires the APK binary; a syscall-trace CSV yields no `AndroidManifest.xml`, no smali, and therefore no LAMDA 4,561 static feature vector.
2. **The CSR/sparse inference contract cannot even be exercised** on this data: there is nothing to extract.
3. Using the CSV syscall features directly would convert the APK candidate from **static** (LAMDA BoW, 4,561 binary features) to **dynamic syscall-sequence** classification — explicitly out of scope per the task constraints ("Do not substitute the LAMDA vectors… Do not introduce a different feature representation without proving compatibility").
4. Therefore **Experiments A and C cannot be executed**, and no truthful v0.2.0 candidate can be built from these archives.

## Manifests

- `data/external/android/1mobile/manifests/archive_centraldir_inventory.json`
- `data/external/android/1mobile/manifests/archive_inventory.json`
- `data/external/android/1mobile/manifests/malware_entries.json`
- `data/external/android/1mobile/manifests/benign_entries.json`
- `data/external/android/1mobile/manifests/trace_sample_stats.json`

## Safety

- No archive was extracted to disk; all inspection used ZIP central-directory and streamed reads.
- No APK executed; none existed.
- Production artifacts and candidate v0.1.0 untouched; Git state preserved.
