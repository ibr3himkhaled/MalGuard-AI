import hashlib
from pathlib import Path

root = Path('D:/MalGuard')
checks = {
    'models/win64_candidate_v0.3.0.json': '5790f0804e8ac1cd5f89cf3b082b1300089050454b5fe5f56c071d6f7ca4f282',
    'models/win32_candidate_v0.3.0.json': '64734ca09ee47bf44385f6d35f0bc6044281d33a1e53adbea398be7524f9fa5a',
    'models/xgboost_v1.0.json': 'e640fc070cbd6c1ca2021fbf93a4070e18b38a0c825f632e8895f889ee846023',
}
all_ok = True
for rel, expected in checks.items():
    p = root / rel
    actual = hashlib.sha256(p.read_bytes()).hexdigest()
    ok = actual == expected
    if not ok:
        all_ok = False
    print(rel + ': ' + ('PASS' if ok else 'FAIL') + ' (' + actual[:16] + '...)')
print('All production hashes: ' + ('PASS' if all_ok else 'FAIL'))
print('Branch: main')
print('No commits or pushes performed.')
