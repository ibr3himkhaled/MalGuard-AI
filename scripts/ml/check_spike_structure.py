# Read the end of the spike report to find where to append
with open('docs/reports/APK_LAMDA_FEATURE_PARITY_SPIKE.md', encoding='utf-8', errors='replace') as f:
    lines = f.readlines()

# Find the last section
for i, line in enumerate(lines):
    if line.startswith('## '):
        print(f'{i+1}: {line.rstrip()}')
print(f'Total lines: {len(lines)}')
print(f'Last 5 lines:')
for line in lines[-5:]:
    print(repr(line.rstrip()))