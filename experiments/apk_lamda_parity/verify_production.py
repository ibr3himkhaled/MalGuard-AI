import hashlib, pathlib, subprocess

root = pathlib.Path('D:/MalGuard')

# Verify production sidecar hash
p = root / 'models' / 'win64_candidate_v0.3.0.json'
actual = hashlib.sha256(p.read_bytes()).hexdigest()
expected = '5790f0804e8ac1cd5f89cf3b082b1300089050454b5fe5f56c071d6f7ca4f282'
match = "MATCH" if actual == expected else "MISMATCH"
print(f'Win64 sidecar: {match} {actual}')

# Verify HEAD and branch
head = subprocess.check_output(['git', '-C', 'D:/MalGuard', 'rev-parse', '--short', 'HEAD'], text=True).strip()
branch = subprocess.check_output(['git', '-C', 'D:/MalGuard', 'rev-parse', '--abbrev-ref', 'HEAD'], text=True).strip()
print(f'HEAD: {head}')
print(f'BRANCH: {branch}')
