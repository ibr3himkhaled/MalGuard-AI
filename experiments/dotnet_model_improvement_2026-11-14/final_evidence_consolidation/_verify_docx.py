import docx, re
d = docx.Document(r"I:\Graduation Project Report\MalGuard_Final_Report_Draft.docx")
h1 = [p.text for p in d.paragraphs if p.style.name == 'H1']
print('H1s:', h1)
words = sum(len(p.text.split()) for p in d.paragraphs)
print('approx words in paragraphs:', words)
print('tables:', len(d.tables))
# ch2 word count
in2 = False; n = 0
for p in d.paragraphs:
    t = p.text.strip()
    if t.startswith('Chapter 2'):
        in2 = True
    elif t.startswith('Chapter 3'):
        in2 = False
    if in2:
        n += len(t.split())
print('chapter 2 approx words:', n)
tp = [p.text for p in d.paragraphs[:25] if p.text.strip()]
print('title page lines:', tp[:8])
