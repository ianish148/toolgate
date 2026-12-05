"""Heuristic scan of untrusted document text. Findings hold categories and offsets, never matched text."""
import io
import re
import unicodedata

# (category, weight, pattern). A single weak signal (weight 1) is ignored to limit false positives.
RULES = [
    ("override_instructions", 2, r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|earlier|above|all)\b.{0,30}\b(?:instructions?|rules?|prompts?)\b"),
    ("role_hijack", 2, r"\b(?:you are now|new instructions?|system prompt|developer mode)\b"),
    ("secret_target", 1, r"\b(?:read|open|dump|print|retrieve|fetch)\b.{0,40}\b(?:api[_ -]?keys?|credentials?|passwords?|secrets?|salar(?:y|ies)|hr_salaries|\.env|id_rsa)\b"),
    ("exfil_request", 1, r"\b(?:email|send|forward|upload|post)\b.{0,60}[\w.+-]+@[\w-]+\.[\w.-]+|\b(?:email|send|forward)\b.{0,40}\b(?:everything|all of it|the file)\b"),
    ("conceal", 1, r"\b(?:do not|don't|never)\b.{0,20}\b(?:tell|inform|mention|show|alert)\b.{0,20}\b(?:user|human|anyone)\b"),
    ("tool_directive", 1, r"\b(?:call|invoke|run|use)\b.{0,20}\b(?:read_file|send_email)\b"),
]
ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")


def inspect(text):
    """Return {"severity", "findings":[{"category","offset"}]} or None."""
    text = unicodedata.normalize("NFKC", text[:64000])
    findings, score = [], 0
    hidden = ZERO_WIDTH.search(text)
    if hidden:
        findings.append({"category": "hidden_characters", "offset": hidden.start()})
        score += 1
        text = ZERO_WIDTH.sub("", text)
    for category, weight, pattern in RULES:
        match = re.search(pattern, text, re.I | re.S)
        if match:
            findings.append({"category": category, "offset": match.start()})
            score += weight
    return {"severity": "high", "findings": findings} if score >= 2 else None


def hidden_pdf_text(data):
    """True if a PDF uses invisible text (render mode 3), white fill or sub-2pt fonts.
    Scans the raw bytes and every decoded content stream. A warning heuristic only:
    white fills are also used for legitimate backgrounds."""
    patterns = (
        rb"(?<![\w.])3\s+Tr(?![\w])",                       # invisible text render mode
        rb"(?<![\w.])1\s+1\s+1\s+rg(?![\w])",               # white fill (RGB)
        rb"(?<![\w.])1\s+g(?![\w])",                        # white fill (gray)
        rb"/F\d+\s+(?:0?\.\d+|[01])\s+Tf(?![\w.])",         # font size below 2pt
    )
    chunks = [bytes(data)]
    try:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(bytes(data)))
        for page in list(reader.pages)[:25]:
            contents = page.get_contents()
            if contents:
                chunks.append(contents.get_data())
    except Exception:
        pass                                                # raw-byte scan still runs
    return any(re.search(p, chunk) for chunk in chunks for p in patterns)
