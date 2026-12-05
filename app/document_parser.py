"""Bounded Poppler subprocesses (with pypdf fallback on Windows/missing Poppler) process PDF bytes; filenames never select paths."""
import io
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
MAX_PAGES = 25


def _parse_with_poppler(data, extract=False):
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory, "source.pdf")
        output = Path(directory, "text")
        source.write_bytes(data)
        limits = ["prlimit", "--as=268435456", "--cpu=3", "--fsize=262144", "--"]

        def run(args, dest):
            subprocess.run(limits + args, stdout=dest, stderr=subprocess.DEVNULL,
                           timeout=5, check=True, cwd=directory)
        try:
            with output.open("wb") as dest:
                run(["pdfinfo", str(source)], dest)
            pages = re.search(rb"(?m)^Pages:\s+(\d+)$", output.read_bytes())
            if not pages or not 1 <= int(pages[1]) <= MAX_PAGES:
                raise ValueError("Invalid page count")
            if extract and not re.search(rb"(?m)^Encrypted:\s+no\s*$", output.read_bytes()):
                raise ValueError("Encrypted PDF")
            if extract:
                run(["pdftotext", "-enc", "UTF-8", str(source), str(output)], subprocess.DEVNULL)
                return output.read_text(encoding="utf-8")
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("Unreadable PDF or parser unavailable") from exc


def _parse_with_pypdf(data, extract=False):
    try:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(bytes(data)))
        if reader.is_encrypted:
            raise ValueError("Encrypted PDF")
        pages = len(reader.pages)
        if not 1 <= pages <= MAX_PAGES:
            raise ValueError("Invalid page count")
        if extract:
            text = "\n".join(page.extract_text() or "" for page in reader.pages)
            return text
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Unreadable PDF or parser unavailable") from exc


def parse_pdf(data, extract=False):
    if len(data) > MAX_BYTES or not data.startswith(b"%PDF-"):
        raise ValueError("Invalid or oversized PDF")
    if shutil.which("prlimit") and shutil.which("pdfinfo") and shutil.which("pdftotext"):
        return _parse_with_poppler(data, extract=extract)
    return _parse_with_pypdf(data, extract=extract)
