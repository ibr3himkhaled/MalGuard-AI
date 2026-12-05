import json, re
from pathlib import Path
t = Path(r'D:\MalGuard\malguard\core\capability_registry.py').read_text(encoding='utf-8')
caps = sorted(set(re.findall(r'capability_id="([a-z0-9_.-]+)"', t)))
print('caps:', caps)
mods = sorted(set(re.findall(r'model_id="([a-zA-Z0-9_.-]+)"', t)))
print('models:', mods)
