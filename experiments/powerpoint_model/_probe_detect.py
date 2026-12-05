import io
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
sys.path.insert(0, r"D:\MalGuard\src")
from malguard.core.file_type_detector import file_type_detector  # noqa: E402

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr(
        "[Content_Types].xml",
        '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org'
        '/package/2006/content-types"><Default Extension="xml" ContentType='
        '"application/xml"/><Override PartName="/ppt/presentation.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.'
        'presentationml.presentation.main+xml"/></Types>')
    z.writestr("ppt/presentation.xml", "<x/>")
data = buf.getvalue()
p = Path(tempfile.gettempdir()) / "probe_deck.pptx"
p.write_bytes(data)
r = file_type_detector.detect(p)
print("pptx detect:", r.file_type, getattr(r, "detected_extension", ""))
p.unlink()

ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 400
p2 = Path(tempfile.gettempdir()) / "probe_deck.ppt"
p2.write_bytes(ole)
r2 = file_type_detector.detect(p2)
print("ppt detect:", r2.file_type)
p2.unlink()
