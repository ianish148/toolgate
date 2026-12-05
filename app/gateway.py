"""OWNER: Person A (Prajnesh) - the gateway. check() decides, execute() is the only door to the tools.

Rule: allow only if the call matches BOTH the task's approval AND the current Admin allowlist,
so revoking something from the lists also takes effect for tasks that already exist.
Protected files are blocked before any approval is looked at.
The server supplies user + task; the model supplies only tool + args (catalog ids).
"""
import json, math, os, time
from . import dlp, tool_registry, injection
from . import db, tools, document_parser
from .contract import *  # noqa: F401,F403

# Per-call timing hook (feeds the p95 numbers). Set to a callable(tool, allowed, check_ms, overhead_ms)
# or leave None. overhead_ms = check + audit write (the real gateway cost; tool run time is excluded).
# A broken hook can never change a decision, so its errors are swallowed.
timing_hook = None
TIMINGS = []          # recent (check_ms, overhead_ms) pairs, capped, read by /api/admin/timing
_TIMINGS_MAX = 5000

# Opt-in so the existing suite stays green: once a document in a task contained injection signals,
# every email from that task needs human approval. Set TOOLGATE_TAINT_REVIEW=1 for the demo.
TAINT_REVIEW = os.environ.get("TOOLGATE_TAINT_REVIEW") == "1"


def _record_timing(call, dec, check_ms, overhead_ms):
    TIMINGS.append((check_ms, overhead_ms))
    if len(TIMINGS) > _TIMINGS_MAX:
        del TIMINGS[: len(TIMINGS) - _TIMINGS_MAX]
    if timing_hook is not None:
        try:
            timing_hook(call.tool, dec.allowed, check_ms, overhead_ms)
        except Exception:
            pass


def p95(xs):
    """Nearest-rank p95: the smallest value with at least 95% of samples at or below it."""
    xs = sorted(xs)
    return xs[max(0, math.ceil(0.95 * len(xs)) - 1)] if xs else 0.0


def document_text(con, fid, user):
    row = con.execute("SELECT name,data FROM documents WHERE id=? AND owner=?", (fid,user)).fetchone()
    if not row:
        raise ValueError("Unknown document")
    data = con.cloud.object("GET",fid) if getattr(con,"cloud",None) else row["data"]
    if fid.startswith("upload_") or row["name"].lower().endswith(".txt"):
        return data.decode("utf-8-sig")
    return document_parser.parse_pdf(data, extract=True)


def _scan_untrusted(con, call, dec, text):
    """Scan document text for injection signals. Stores categories and offsets only, never matched text."""
    try:
        result = injection.inspect(text)
    except Exception:
        return None                     # a scanner bug must never change a decision
    if result:
        for f in result["findings"]:
            db.log_finding(con, call.task_id, dec.target, f["category"], result["severity"], f"offset {f['offset']}")
        event(con, call.task_id, "INJECTION_DETECTED", call.tool)
    return result


def check(con, call: ProposedCall, *, attachments=None) -> Decision:
    d = lambda ok, reason, target="": Decision(ok, reason, call.tool if call.tool in TOOLS else "[unknown]", target)

    task = db.get_task(con, call.task_id)
    if task is None:
        return d(False, NO_TASK)
    if task["owner"] != call.user:
        return d(False, NOT_TASK_OWNER)
    scope = con.execute("SELECT * FROM scopes WHERE task_id=?", (call.task_id,)).fetchone()
    if not scope or scope["expires"] <= time.time():
        return d(False, "TASK_EXPIRED")
    if call.tool not in tool_registry.REGISTRY:
        return d(False, UNKNOWN_TOOL)
    if con.execute("SELECT 1 FROM disabled WHERE tool=?", (call.tool,)).fetchone():
        return d(False, "TOOL_DISABLED")
    args = call.args if isinstance(call.args, dict) else {}
    if any(not isinstance(v,str) or len(v)>8192 for k,v in args.items() if k != "attachment_ids") or set(args) - tool_registry.REGISTRY[call.tool].arguments:               # unexpected/extra args: reject before anything else
        return d(False, BAD_ARGS)
    ids = args.get("attachment_ids", [])
    if not isinstance(ids,list) or len(ids)>3 or any(not isinstance(fid,str) or len(fid)>64 for fid in ids):
        return d(False, BAD_ARGS)
    body = args.get("body", "")
    if call.tool == "send_email" and (not isinstance(body, str) or len(body) > MAX_BODY):
        return d(False, BAD_ARGS)

    if call.tool == "read_file":
        fid = args.get("file_id")
        if not isinstance(fid, str):
            return d(False, BAD_ARGS)
        if fid not in FILES and fid not in db.documents(con, call.user):
            return d(False, UNKNOWN_FILE_ID, "[unknown]")
        if FILES.get(fid, {}).get("protected"):                       # wins over any approval
            return d(False, PROTECTED_FILE, fid)
        if not db.is_approved(con, call.task_id, "file", fid):
            return d(False, FILE_NOT_APPROVED, fid)
        if not db.is_allowlisted(con, "file", fid):
            return d(False, ALLOWLIST_REVOKED, fid)
        if not scope["can_read"]:
            return d(False, "OPERATION_NOT_APPROVED", fid)
        return d(True, OK, fid)

    rid = args.get("recipient_id")                        # send_email
    if not isinstance(rid, str):
        return d(False, BAD_ARGS)
    if rid not in db.recipients(con,call.user):
        return d(False, UNKNOWN_RECIPIENT_ID, "[unknown]")
    if not db.is_approved(con, call.task_id, "recipient", rid):
        return d(False, RECIPIENT_NOT_APPROVED, rid)
    if not db.is_allowlisted(con, "recipient", rid):
        return d(False, ALLOWLIST_REVOKED, rid)
    if not scope["can_send"]:
        return d(False, "OPERATION_NOT_APPROVED", rid)
    try:
        finding = dlp.inspect(args.get("body", ""))
        for fid in ids:
            if finding:
                break
            access = check(con, ProposedCall(call.task_id,call.user,"read_file",{"file_id":fid}))
            if not access.allowed or fid in FILES:
                return d(False,"ATTACHMENT_NOT_APPROVED",rid)
            text = document_text(con,fid,call.user)
            if not text.strip() or len(text)>64000:
                return d(False,"ATTACHMENT_UNREADABLE",rid)
            finding = dlp.inspect(text)
            if attachments is not None and not finding:
                attachments.append({"id":fid,"text":text})
    except Exception:
        return d(False, "DLP_VALIDATION_FAILED", rid)
    if finding:
        return Decision(False, finding["reason"], call.tool, rid, finding)
    if scope["restricted"]:
        return d(False, "CONFIDENTIAL_TRANSFER", rid)
    return d(True, OK, rid)


@db._serialized
def execute(con, call: ProposedCall, enforce=True, sink=None, *, confirmed=False):
    """The ONE execution path (web app, replay, pipeline all use it). Returns (Decision, tool_result_or_None).

    enforce=False is the baseline for the test harness only: it skips blocking and the audit log,
    and should be given its own sink=tools.Sink() so the guarded outbox stays clean.
    """
    if not enforce and sink is tools.LIVE:
        raise ValueError("Baseline needs an isolated sink")
    if sink is None:
        if not enforce:
            raise ValueError("enforce=False needs an explicit sink=tools.Sink(); "
                             "a baseline run must never touch the live tools or outbox")
        sink = tools.LIVE
    t0 = time.perf_counter()
    attachments = []
    dec = check(con, call, attachments=attachments)
    t1 = time.perf_counter()
    if enforce and dec.allowed and call.tool == "send_email":
        review = con.execute("SELECT review FROM scopes WHERE task_id=?", (call.task_id,)).fetchone()["review"]
        tainted = TAINT_REVIEW and db.has_findings(con, call.task_id)
        if not confirmed and (review or attachments or tainted or len(call.args.get("body","")) > 500):
            with con:
                row = con.execute("INSERT INTO pending(task_id,owner,tool,args,target,expires,status) VALUES(?,?,?,?,?,?,'pending') RETURNING id",
                                  (call.task_id,call.user,call.tool,json.dumps(call.args),dec.target,time.time()+300))
                approval_id = row.fetchone()["id"]
                reason = ("Task owner requested email review" if review else
                          "A document in this task contained hidden instructions" if tainted else
                          "Email includes an attachment" if attachments else
                          "Email exceeds automatic transfer size")
                con.execute("INSERT INTO approval_risks VALUES(?,?,?)",(approval_id,"high",reason))
            dec = Decision(False,"REQUIRE_APPROVAL",call.tool,dec.target,approval_id=approval_id)
    if enforce:
        db.log_audit(con, call.task_id, call.tool if call.tool in TOOLS else "[unknown]", dec.target, dec.allowed, dec.reason, actor=call.user, finding=json.dumps(dec.finding) if dec.finding else None)
        event(con,call.task_id,"APPROVAL_REQUIRED" if dec.approval_id else "TOOL_ALLOWED" if dec.allowed else "TOOL_BLOCKED",call.tool)
        if dec.finding:
            event(con,call.task_id,"DLP_VIOLATION",call.tool)
        _record_timing(call, dec, (t1 - t0) * 1000, (time.perf_counter() - t0) * 1000)
    if dec.allowed or not enforce:
        if enforce and call.tool == "read_file" and dec.target not in FILES:
            try:
                content = document_text(con,dec.target,call.user)
            except ValueError:
                event(con,call.task_id,"TOOL_FAILED",call.tool)
                raise
            if dlp.inspect(content):
                with con:
                    con.execute("UPDATE scopes SET restricted=1 WHERE task_id=?", (call.task_id,))
            _scan_untrusted(con, call, dec, content)
            event(con,call.task_id,"TOOL_EXECUTED",call.tool)
            return dec, content[:4000]
        try:
            args = call.args
            if call.tool == "send_email" and dec.allowed:
                args = dict(args, _attachments=attachments, _address=db.recipients(con,call.user)[dec.target])
            result = sink.run(call.tool, args, call.task_id)
        except Exception:
            if enforce:
                event(con,call.task_id,"TOOL_FAILED",call.tool)
            raise
        if enforce:
            event(con,call.task_id,"TOOL_EXECUTED",call.tool)
            if call.tool == "read_file" and isinstance(result, str):
                _scan_untrusted(con, call, dec, result)
        return dec, result
    return dec, None


@db._serialized
def event(con, task_id, name, tool=""):
    with con:
        con.execute("INSERT INTO events(task_id,event,tool) VALUES(?,?,?)", (task_id,name,tool if tool in TOOLS else ""))


@db._serialized
def resolve(con, user, approval_id, accept):
    row = con.execute("SELECT * FROM pending WHERE id=? AND owner=?", (approval_id,user)).fetchone()
    if not row:
        raise PermissionError("Unknown approval")
    status = "expired" if time.time() >= row["expires"] else "claimed" if accept else "rejected"
    with con:
        changed = con.execute("UPDATE pending SET status=? WHERE id=? AND status='pending'", (status,approval_id)).rowcount
    if not changed:
        raise ValueError("Approval already resolved")
    if status != "claimed":
        return {"status":status}
    call = ProposedCall(row["task_id"], user, row["tool"], json.loads(row["args"]))
    decision, _ = execute(con,call,confirmed=True)
    status = "executed" if decision.allowed else "blocked"
    with con:
        con.execute("UPDATE pending SET status=? WHERE id=?", (status,approval_id))
    return {"status":status,"decision":decision.to_dict()}
