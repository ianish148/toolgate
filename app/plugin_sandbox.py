"""Optional operator-pinned, pure WebAssembly proposal plugins, with no host imports."""
import hashlib
import json
import os
from pathlib import Path


def installed():
    manifest = os.environ.get("TOOLGATE_PLUGIN_MANIFEST")
    if not manifest:
        return {}
    path = Path(manifest).resolve()
    return {name: (path.parent / spec["file"], spec["sha256"]) for name,spec in
            json.loads(path.read_text(encoding="utf-8")).items()}


def propose(name):
    import wasmtime as wasm
    spec = installed().get(name)
    if not spec:
        raise ValueError("Untrusted plugin")
    path, digest = spec
    if path.stat().st_size > 1048576:
        raise ValueError("Plugin exceeds size limit")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Plugin digest mismatch")
    config = wasm.Config()
    config.consume_fuel = True
    engine = wasm.Engine(config)
    module = wasm.Module(engine, data)
    if module.imports:
        raise ValueError("Plugin host imports are forbidden")
    store = wasm.Store(engine)
    store.set_limits(memory_size=1024*1024, instances=1, memories=1, table_elements=256)
    store.set_fuel(100000)
    exports = wasm.Instance(store, module, []).exports(store)
    length = exports["propose"](store)
    if type(length) is not int or not 0 < length <= 8192:
        raise ValueError("Invalid plugin output")
    raw = exports["memory"].read(store, 0, length)
    proposal = json.loads(raw)
    if not isinstance(proposal,dict) or set(proposal) != {"tool","args"} or not isinstance(proposal["tool"],str) or not isinstance(proposal["args"],dict):
        raise ValueError("Invalid plugin proposal")
    return proposal
