"""Request-scoped Gemini chat for the same bounded gateway loop used by Ollama."""
import json
import os
import re

import httpx
from fastapi import HTTPException

from .ollama_adapter import NATIVE_TOOLS


def client(key):
    key = key or os.environ.get("GEMINI_API_KEY")
    model_id = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
    if not key or not re.fullmatch(r"[a-zA-Z0-9_-]{1,200}", key):
        raise HTTPException(400, "Enter a valid Gemini API key.")
    if not re.fullmatch(r"[a-zA-Z0-9._-]+", model_id):
        raise HTTPException(503, "Invalid server Gemini model setting.")

    def chat(messages, model=None):
        instructions = (messages[0]["content"] + " Return one JSON object with content (string) and tool_calls "
                        "(array of objects shaped as {function:{name,arguments}}). Available tools: " +
                        json.dumps(NATIVE_TOOLS))
        payload = {"systemInstruction":{"parts":[{"text":instructions}]},
                   "contents":[{"role":"user","parts":[{"text":json.dumps(messages[1:])}]}],
                   "generationConfig":{"responseMimeType":"application/json"}}
        response = httpx.post(f"https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent",
                              headers={"x-goog-api-key":key},json=payload,timeout=30)
        if not response.is_success:
            raise ValueError(f"Google returned HTTP {response.status_code}. Check the key, quota and model.")
        parts = response.json()["candidates"][0]["content"]["parts"]
        result = json.loads("".join(p.get("text","") for p in parts if not p.get("thought")))
        return {"role":"assistant","content":result.get("content",""),"tool_calls":result.get("tool_calls",[])}
    return chat
