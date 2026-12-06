# Legacy APK training script

The original root-level `train_full_apk.py` was a one-off training script hard-coded to `E:/MalGuard` and wrote directly into `E:/MalGuard/models`. It is retained here for historical reference only.

Do not run it as a current training workflow. It has no portable data-path configuration, no production registry integration and no overwrite protection. Review and redesign it before any reuse.
