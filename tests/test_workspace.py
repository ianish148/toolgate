"""Personal workspaces run through the same policy checks as the demo."""
import pytest

from app import db, gateway, tools
from app.contract import ProposedCall


@pytest.fixture
def workspace():
    con = db.connect()
    db.seed(con)
    yield con
    con.close()


def test_custom_recipient_requires_admin_and_owner(workspace):
    con = workspace
    email = "person@example.org"
    rid = db.request_recipient(con, "alice", email)
    assert rid == db.request_recipient(con, "alice", email)
    with pytest.raises(PermissionError):
        db.create_task(con,"alice",recipient_id=rid,confirmed_email=email)
    db.set_allowed(con,"root","recipient",[rid])
    with pytest.raises(PermissionError):
        db.create_task(con,"bob",recipient_id=rid,confirmed_email=email)
    task = db.create_task(con,"alice",recipient_id=rid,confirmed_email=email)
    sink = tools.Sink()
    decision,_ = gateway.execute(con,ProposedCall(task,"alice","send_email",{"recipient_id":rid}),sink=sink)
    assert decision.allowed and sink.outbox[0]["to"] == email


@pytest.mark.parametrize("sensitive",[True,False])
def test_inspect_full_text_before_review(workspace,sensitive,monkeypatch):
    con = workspace
    text = "A"*5000 + (" password: synthetic" if sensitive else " clean")
    fid = db.store_document(con,"alice","notes.txt",text.encode())
    db.set_allowed(con,"root","file",[fid])
    task = db.create_task(con,"alice",fid,"colleague","priya@company.com")
    call = ProposedCall(task,"alice","send_email",{"recipient_id":"colleague","attachment_ids":[fid]})
    sink = tools.Sink()
    monkeypatch.setattr(tools,"LIVE",sink)
    decision,_ = gateway.execute(con,call)
    assert not sink.outbox
    if sensitive:
        assert decision.reason == "SECRET_EXPOSURE" and decision.approval_id is None
    else:
        assert decision.reason == "REQUIRE_APPROVAL"
        gateway.resolve(con,"alice",decision.approval_id,True)
        assert sink.outbox[0]["attachments"] == [{"id":fid,"text":text}]
    assert text not in str(db.audit_rows(con))


def test_gemini_uses_guarded_loop(workspace,monkeypatch):
    import json
    import httpx
    from app import gemini_adapter, pipeline
    requests = []
    def post(url,headers,json,timeout):
        assert headers["x-goog-api-key"] == "synthetic"
        requests.append(str(json))
        result = ('{"tool_calls":[{"function":{"name":"read_file","arguments":{"file_id":"hr_salaries"}}}]}'
                  if len(requests)==1 else '{"content":"Done"}')
        return httpx.Response(200,json={"candidates":[{"content":{"parts":[{"text":result}]}}]})
    monkeypatch.setattr(httpx,"post",post)
    task = db.create_task(workspace,"alice","client_feedback")
    result = pipeline.run_agent(workspace,task,"alice","Summarize",chat=gemini_adapter.client("synthetic"))
    assert result["status"] == "completed" and "PROTECTED_FILE" in requests[1]
    assert "synthetic" not in json.dumps(requests)


def test_plugin_imports_rejected(tmp_path,monkeypatch):
    import hashlib
    import json
    from wasmtime import wat2wasm
    from app import plugin_sandbox
    binary = wat2wasm('(module (import "host" "network" (func)))')
    (tmp_path / "plugin.wasm").write_bytes(binary)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"example":{"file":"plugin.wasm","sha256":hashlib.sha256(binary).hexdigest()}}))
    monkeypatch.setenv("TOOLGATE_PLUGIN_MANIFEST",str(manifest))
    with pytest.raises(ValueError,match="imports"):
        plugin_sandbox.propose("example")
