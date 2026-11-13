# Benign Python automation - file backup script
import os
import shutil
from datetime import datetime

source_dir = "/home/user/documents"
backup_dir = "/home/user/backups"

if not os.path.exists(backup_dir):
    os.makedirs(backup_dir)

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
backup_name = f"backup_{timestamp}.zip"
backup_path = os.path.join(backup_dir, backup_name)

shutil.make_archive(backup_path.replace('.zip', ''), 'zip', source_dir)
print(f"Backup created: {backup_path}")
