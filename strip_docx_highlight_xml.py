from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


DOCX = Path("MARK1_thesis_updated.docx")

with tempfile.TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    with ZipFile(DOCX, "r") as zin:
        zin.extractall(tmp_path)

    document_xml = tmp_path / "word" / "document.xml"
    xml = document_xml.read_text(encoding="utf-8")
    xml = re.sub(r"<w:highlight\b[^>]*/>", "", xml)
    xml = re.sub(r"<w:highlight\b[^>]*>.*?</w:highlight>", "", xml)
    document_xml.write_text(xml, encoding="utf-8")

    backup = DOCX.with_suffix(".docx.bak")
    shutil.copy2(DOCX, backup)
    with ZipFile(DOCX, "w", ZIP_DEFLATED) as zout:
        for path in tmp_path.rglob("*"):
            if path.is_file():
                zout.write(path, path.relative_to(tmp_path).as_posix())

print("stripped all XML highlight tags")
