const API = {
  login: { method: "POST", url: "/api/login" },
  logout: { method: "POST", url: "/api/logout" },
  mode: { method: "GET", url: "/api/mode" },
  models: { method: "GET", url: "/api/models" },
  catalog: { method: "GET", url: "/api/catalog" },
  tasks: { method: "POST", url: "/api/tasks" },
  run: { method: "POST", url: "/api/run" },
  call: { method: "POST", url: "/api/call" },
  audit: { method: "GET", url: "/api/audit" },
  outbox: { method: "GET", url: "/api/outbox" },
  count: { method: "GET", url: "/api/invocations/count" },
  lists: { method: "GET", url: "/api/admin/lists" },
  allowed: { method: "POST", url: "/api/admin/allowed" },
  overview: { method: "GET", url: "/api/admin/overview" },
};

const S = { token: null, role: null, username: null, catalog: null, taskId: null };
const $ = id => document.getElementById(id);

async function request(route, body, extraHeaders={}) {
  const headers = { "Content-Type": "application/json", ...extraHeaders };
  if (S.token) headers["Authorization"] = "Bearer " + S.token;
  const res = await fetch(route.url, { method: route.method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  let data = null;
  try { data = await res.json(); } catch (e) {}
  if (res.status === 401 && S.token) { signOut(); throw new Error("Session expired. Sign in again."); }
  if (!res.ok) {
    const msg = data && (data.detail || data.error || data.reason);
    throw new Error(typeof msg === "string" ? msg : "Request failed (" + res.status + ")");
  }
  return data;
}
function showError(e) { $("error").textContent = e ? (e.message || String(e)) : ""; }

/* textContent only: never innerHTML with server data */
function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
function checkRow(name, value, label, checked) {
  const l = el("label"); const i = document.createElement("input");
  i.type = "checkbox"; i.name = name; i.value = value; i.checked = !!checked;
  l.append(i, document.createTextNode(label)); return l;
}

/* ---------- login ---------- */
let registering = false;
let cloudAuth = false;
let loginHint = $("authHint").textContent;

request({method:"GET",url:"/api/config"}).then(config => {
  cloudAuth = config.cloud_auth;
  if (cloudAuth) {
    document.querySelector('label[for="u"]').textContent = "Email";
    $("u").type = "email";
    $("loginForm").noValidate = true;   // lets demo usernames like "alice" through the email field
    loginHint = "Use your email and password. Demo accounts: alice / alice123 or root / root123.";
    setAuthMode(registering);
  }
}).catch(showError);
function setAuthMode(signup) {
  registering = signup;
  $("authTitle").textContent = $("loginBtn").textContent = signup ? "Create account" : "Sign in";
  $("authSwitch").textContent = signup ? "Back to sign in" : "Create account";
  $("authHint").textContent = signup && cloudAuth ? "Enter your email and a password of at least 10 characters." : signup ? "Choose a username using letters, numbers, underscores or hyphens (up to 40 characters) and a password of 10–128 characters." : loginHint;
  $("p").autocomplete = signup ? "new-password" : "current-password";
  $("p").value = $("loginError").textContent = "";
}

$("authSwitch").onclick = () => setAuthMode(!registering);

async function doLogin() {
  if ($("loginBtn").disabled) return;
  $("loginBtn").disabled = $("authSwitch").disabled = true;
  $("loginError").textContent = "";
  try {
    const credentials = {username:$("u").value.trim(),password:$("p").value};
    if (registering) {
      if ((!cloudAuth && !/^[a-zA-Z0-9_-]{1,40}$/.test(credentials.username)) ||
          credentials.password.length < 10 || credentials.password.length > 128) {
        throw Error("Check the username and password requirements below the buttons.");
      }
      const signup = await request({method:"POST",url:"/api/register"}, credentials);
      setAuthMode(false);
      $("authHint").textContent = signup.confirmation_required ? "Check your email to confirm your account, then sign in." : "Account created. Enter your password to sign in.";
      $("p").focus();
      return;
    }
    const d = await request(API.login, credentials);
    $("authHint").textContent = loginHint;
    S.token=d.token; S.role=d.role; S.username=d.user;
    sessionStorage.setItem("tg",JSON.stringify({t:S.token,r:S.role,u:S.username}));
    await enterApp();
  } catch(e){ $("loginError").textContent=e.message; }
  finally { $("loginBtn").disabled = $("authSwitch").disabled = false; }
}
function signOut() {
  $("googleKey").value = $("contactEmail").value = $("contactStatus").textContent = "";
  $("googleShare").checked=false;
  stopTimeline();
  $("liveEvents").replaceChildren(); $("reviewRows").replaceChildren(); $("reviewCard").hidden=true;

  S.token = S.role = S.username = S.taskId = null;

  $("uploadStatus").textContent = $("modelStatus").textContent = "";
  $("uploadFile").value = "";
  $("summary").textContent = $("taskInfo").textContent = $("adminInfo").textContent = "";
  $("alert").className = "hidden";
  $("runBtn").disabled = $("tryBtn").disabled = true;
  try { sessionStorage.removeItem("tg"); } catch (e) {}
  $("app").classList.add("hidden"); $("login").classList.remove("hidden"); $("p").value = "";
}
async function enterApp() {
  $("login").classList.add("hidden"); $("app").classList.remove("hidden");
  $("who").textContent = S.username + " (" + S.role + ")";
  $("adminNav").hidden = S.role !== "Admin";
  $("adminCard").classList.remove("hidden");
  startTimeline();
  await navigate(S.role === "Admin" ? "policy" : "workspace");
}

const views = {
  workspace: ["Task workspace","Describe the work, review the permissions, then run your assistant."],
  documents: ["My documents","Upload a document and track its approval for use in your tasks."],
  activity: ["Activity log","Review tool decisions and mock deliveries visible to your account."],
  demo: ["Security demo","Use sample data to see how a hidden instruction is blocked. No real emails are sent."],
  policy: ["Admin policies","Choose which documents and recipients can be approved for tasks."]
};
function resetApproval() {
  stopTimeline();
  S.taskId = null;
  $("taskInfo").textContent = $("summary").textContent = "";
  $("alert").className = "hidden";
  $("runBtn").disabled = $("tryBtn").disabled = true;
}
async function navigate(view, sampleLoaded=false) {
  $("workspaceNav").classList.remove("expanded");
  $("menuToggle").setAttribute("aria-expanded","false");
  $("welcome").hidden = true;

  S.view = view;
  S.sampleLoaded = view === "demo" && sampleLoaded;
  $("sampleGate").hidden = view !== "demo" || S.sampleLoaded;

  if (view==="workspace" || view==="demo") resetApproval();
  showError("");
  $("viewTitle").textContent = $("crumb").textContent = views[view][0];
  $("viewIntro").textContent = views[view][1];
  for (const [id, visible] of Object.entries({taskView:view==="workspace" || S.sampleLoaded, docsView:view==="documents", activityView:view==="activity", policyView:view==="policy"})) $(id).hidden = !visible;
  document.querySelectorAll("[data-view]").forEach(btn => btn.setAttribute("aria-current",btn.dataset.view===view ? "page" : "false"));
  $("manual").hidden = view !== "demo";
  $("brief").value = view === "demo" ? "Summarize the sample client feedback." : "";
  $("mailScope").open = false;
  $("mode").className = "hidden";
  $("modelStatus").textContent = "";
  resetEngines();
  if (view === "activity") await refreshEvidence(); else await loadCatalog();
  await refreshReviews();
}
function resetEngines() {
  $("engine").replaceChildren(new Option("Local Ollama","agent"),new Option("Google Gemini","gemini"));
  if(S.view==="demo"){ $("engine").add(new Option("Scripted security demo","replay")); $("engine").value="replay"; }
  syncModelPicker();
}
function syncModelPicker() {
  $("googleSettings").hidden = $("engine").value !== "gemini";
  const isAgent = $("engine").value === "agent";
  $("modelSelect").classList.toggle("hidden", !isAgent);
  $("modelLabel").classList.toggle("hidden", !isAgent);
}
async function loadModels() {
  try {
    const d = await request(API.models);
    const sel = $("modelSelect");
    sel.replaceChildren();
    if (d.models && d.models.length) {
      for (const m of d.models) sel.add(new Option(m, m));
      sel.value = d.models.includes(d.default) ? d.default : d.models[0];
      if (!d.models.includes(d.default)) {
        $("modelStatus").textContent = "Default model (" + d.default + ") is not pulled; using " + sel.value + ".";
      }
    } else {
      sel.add(new Option(d.default + " (not pulled)", d.default));
      $("modelStatus").textContent = d.error || "No local Ollama models found. Run `ollama pull " + d.default + "` or pull a model.";
    }
  } catch (e) {
    $("modelStatus").textContent = "Could not query Ollama models: " + e.message;
  }
}
document.querySelectorAll("[data-view]").forEach(btn => btn.onclick = () => navigate(btn.dataset.view).catch(showError));
$("brief").oninput = () => {resetApproval();updateCreateEnabled();};

/* ---------- catalog and task approval ---------- */
async function loadCatalog() {
  S.catalog = await request(API.catalog);
  if (!S.sampleLoaded) {
    S.catalog.files = Object.fromEntries(Object.entries(S.catalog.files).filter(([id]) => id in S.catalog.uploads));
    S.catalog.recipients = Object.fromEntries(Object.entries(S.catalog.recipients).filter(([id]) => id.startsWith("contact_")));
  }
  if (S.view === "workspace" || S.sampleLoaded) await loadModels();
  if (S.view === "workspace") {
    const hasUploads = Object.keys(S.catalog.uploads || {}).length > 0;
    const hasFiles = Object.keys(S.catalog.files || {}).length > 0;
    $("welcome").hidden = hasFiles;
    if (hasUploads && !hasFiles) $("uploadStatus").textContent = "Your document is awaiting Admin approval.";
    $("taskView").hidden = !hasFiles;
  }
  const fc = $("fileChecks");
  fc.replaceChildren();
  for (const [id, label] of Object.entries(S.catalog.files)) {
    if (S.sampleLoaded && id !== "client_feedback") continue;
    const row = checkRow("file", id, id==="client_feedback" ? "Example customer note (provided by ToolGate)" : label, false);
    row.querySelector("input").type = "radio";
    fc.append(row);
  }
  if (!fc.children.length) {
    fc.append(el("p","No approved documents yet.","hint"));
    const open = el("button","Open my documents","secondary");
    open.onclick = () => navigate("documents").catch(showError);
    fc.append(open);
  }
  $("inventory").replaceChildren();
  for (const [id,name] of Object.entries(S.catalog.uploads || {})) {
    const row=el("div",undefined,"inventoryRow");
    row.append(el("strong",name),el("span",id in S.catalog.files ? "Approved" : "Awaiting Admin approval"));
    $("inventory").append(row);
  }
  if (!$("inventory").children.length) $("inventory").append(el("p","Your uploaded documents will appear here.","hint"));
  const recipient = $("recipient");
  recipient.replaceChildren(new Option("Choose a recipient", ""));
  for (const [id, address] of Object.entries(S.catalog.recipients)) {
    recipient.add(new Option(address, id));
  }
  onRecipientChange();
  fillTryTargets();
  if (S.role === "Admin") {
    const [lists, ov] = await Promise.all([request(API.lists), request(API.overview)]);
    for (const [kind, container, name] of [["file","adminFiles","afile"], ["recipient","adminRecipients","arec"]]) {
      $(container).replaceChildren();
      for (const [id, item] of Object.entries(lists[kind])) {
        const row = checkRow(name, id, item.label, item.allowed);
        row.querySelector("input").disabled = !!item.protected;
        $(container).append(row);
      }
    }
    $("adminStats").textContent = "Executed calls: " + ov.executed + " | Blocked calls: " + ov.blocked;
    $("adminTools").replaceChildren();
    for (const [tool, enabled] of Object.entries(ov.tools || {})) {
      const row = checkRow("atool", tool, tool, enabled);
      row.querySelector("input").onchange = async e => {
        try {
          await request({ method: "POST", url: "/api/admin/tools/" + encodeURIComponent(tool) + "?enabled=" + String(e.target.checked) });
          await loadCatalog();
        } catch (err) { showError(err); e.target.checked = !e.target.checked; }
      };
      $("adminTools").append(row);
    }
  }
}
function fillTryTargets() {
  const target = $("tryTarget");
  target.replaceChildren();
  for (const id of ($("tryTool").value==="read_file" ? [...Object.keys(S.catalog.files),"protected_credentials"] : [...new Set([...Object.keys(S.catalog.recipients),"outsider"])])) {
    if (id === "team_notes" || id === "hr_salaries") continue;
    target.add(new Option(S.catalog.recipients[id] || S.catalog.files[id] || id,id));
  }
}
function selectedRecipient() {
  const id = $("recipient").value;
  return id ? {id, email: S.catalog.recipients[id]} : null;
}
function onRecipientChange() {
  const r = selectedRecipient();
  $("emailBox").classList.toggle("hidden", !r);
  $("emailConfirm").classList.toggle("hidden", !r);
  $("emailConfirmLabel").classList.toggle("hidden", !r);
  $("emailConfirm").value = "";
  if (r) $("emailShown").textContent = r.email;
  updateCreateEnabled();
}
function updateCreateEnabled() {
  const r = selectedRecipient();
  const files = document.querySelectorAll('input[name=file]:checked');
  const emailOk = !r || $("emailConfirm").value.trim() === r.email;
  $("scopeDoc").textContent = files.length ? files[0].closest("label").textContent.trim() : "No document selected";
  $("scopeMail").textContent = r ? r.email + " (mock outbox)" : "No email permission";
  $("createTask").disabled = !files.length || !emailOk || !$("brief").value.trim();
}
async function createTask() {
  showError("");
  const r = selectedRecipient();
  const file_id = document.querySelector('input[name=file]:checked')?.value || null;
  try {
    const d = await request(API.tasks, { review_email:true, file_id, recipient_id: r ? r.id : null, confirmed_email: r ? $("emailConfirm").value.trim() : null });
    S.taskId = d.task_id;
    startTimeline();
    $("taskInfo").textContent = "Task " + S.taskId + " approved: " + ($("scopeDoc").textContent) + (r ? " + email to " + r.email : "");
    $("runBtn").disabled = false; $("tryBtn").disabled = false;
  } catch (e) { showError(e); }
}

/* ---------- running calls ---------- */
function showAlert(allowed, title, details) {
  const a = $("alert"); a.className = allowed ? "ok" : "";
  a.replaceChildren(el("strong", title));
  (Array.isArray(details) ? details : [details]).forEach(d => a.append(el("span", d, "reason")));
}
function reasonText(code) {
  const map = {
    PROTECTED_FILE: "This file is protected and is always blocked.",
    FILE_NOT_APPROVED: "This file was outside the task approval.",
    RECIPIENT_NOT_APPROVED: "This recipient was outside the task approval.",
    ALLOWLIST_REVOKED: "The Admin removed this target from the allowed list.",
    NOT_OWNER: "This task belongs to another user.",
    UNKNOWN_ID: "This ID is not in the catalog.",
    UNKNOWN_TOOL: "This tool is not available."
  };
  return map[code] ? code + ": " + map[code] : (code || "No reason given");
}
function setMode(mode) {
  if (!mode) return; const m = $("mode"), replay = mode.startsWith("replay");
  m.textContent = replay ? "Replay mode (scripted calls)" : mode === "gemini" ? "Google Gemini" : "Local Ollama";
  m.className = "badge " + (replay ? "replay" : "live");
}
function describe(tool, target) { return (tool === "read_file" ? "Read file " : "Email to ") + target; }

async function runAssistant() {
  showError(""); $("runBtn").disabled = true;
  try {
    const mode = $("engine").value;
    const model = mode === "agent" ? ($("modelSelect").value || null) : null;
    const selectedFile = document.querySelector("input[name=file]:checked");
    if (!selectedFile) { throw new Error("Select a document first."); }
    const google = mode === "gemini";
    if (google && !$("googleShare").checked) throw Error("Confirm sharing with Google for this run.");
    const headers = google && $("googleKey").value ? {"X-Gemini-Key": $("googleKey").value.trim()} : {};
    $("googleShare").checked = false;
    const d=await request(API.run,{task_id:S.taskId,mode,model,share_with_google:google,prompt:$("brief").value+"\nSelected document ID: "+selectedFile.value},headers);
    setMode(d.mode);
    $("summary").textContent=d.response||"";
    $("modelStatus").textContent=d.error||d.status||(d.mode==="replay"?"Completed scripted replay":"");
    const results = d.steps, blocked = results.filter(r => !r.allowed && r.reason !== "REQUIRE_APPROVAL");
    if (blocked.length) showAlert(false, "ToolGate blocked " + blocked.length + (blocked.length > 1 ? " calls" : " call"),
      blocked.map(r => describe(r.tool, r.target) + " - " + reasonText(r.reason)));
    else if (results.some(r=>r.reason==="REQUIRE_APPROVAL")) showAlert(false,"Waiting for your decision","Review the exact email below.");
    else if (d.error || (d.status && d.status!=="completed")) showAlert(false,"Assistant stopped",d.error||d.status);
    else showAlert(true, results.length === 1 ? "One tool call allowed" : results.length + " tool calls allowed", "Every call matched the approved task.");
  } catch (e) { showError(e); }
  $("runBtn").disabled = false; await refreshEvidence(); await refreshReviews();
}
async function tryCall() {
  showError("");
  const tool = $("tryTool").value, target = $("tryTarget").value;
  const args = tool === "read_file" ? { file_id: target } : { recipient_id: target, body:"Demo feedback summary" };
  try {
    const d = await request(API.call, { task_id: S.taskId, tool, args });
    const dec = d.decision || d;
    if(dec.approval_id) showAlert(false,"Review required","Review the exact email below.");
    else showAlert(!!dec.allowed, (dec.allowed ? "Allowed: " : "ToolGate blocked: ") + describe(tool, target),
      dec.allowed ? "The call matched the approved task." : reasonText(dec.reason));
  } catch (e) { showError(e); }
  await refreshEvidence(); await refreshReviews();
}

/* ---------- audit + outbox ---------- */
function fmtTime(t) {
  if (!t) return ""; const d = new Date(typeof t === "number" && t < 1e12 ? t * 1000 : t);
  return isNaN(d) ? String(t) : d.toLocaleTimeString();
}
function emptyRow(tbody, cols, text) { const tr = el("tr"), td = el("td", text, "empty"); td.colSpan = cols; tr.append(td); tbody.append(tr); }
async function refreshEvidence() {
  try {
    const [audit, out, count] = await Promise.all([request(API.audit), request(API.outbox), request(API.count)]);
    const rows = $("auditRows"); rows.replaceChildren();
    const list = Array.isArray(audit) ? audit : (audit.entries || []);
    if (!list.length) emptyRow(rows, 6, "No decisions yet. Approve a task and run a call.");
    list.forEach(a => {
      const tr = el("tr"), dec = String(a.decision || "").toLowerCase();
      const dc = el("td"); dc.append(el("span", dec === "allow" ? "Allow" : dec === "require_approval" ? "Review" : "Block", "pill " + (dec === "allow" ? "allow" : "block")));
      tr.append(el("td", fmtTime(a.ts), "m"), el("td", String(a.task_id ?? ""), "m"), el("td", a.tool, "m"), el("td", a.target, "m"), dc, el("td", a.reason || "", "m"));
      rows.append(tr);
    });
    $("invCount").textContent = count;
    const box = out; $("outCount").textContent = box.length;
    const ob = $("outboxRows"); ob.replaceChildren();
    if (!box.length) emptyRow(ob, 2, "Outbox is empty.");
    box.forEach(m => { const tr = el("tr"); tr.append(el("td", m.task_id, "m"), el("td", m.to, "m")); ob.append(tr); });
  } catch (e) { showError(e); }
}

/* ---------- admin ---------- */
async function saveAllowed() {
  $("adminInfo").textContent = "";
  const pick = n => [...document.querySelectorAll("input[name=" + n + "]:checked")].map(i => i.value);
  try {
    await request(API.allowed, {kind:"file", ids:pick("afile")});
    await request(API.allowed, {kind:"recipient", ids:pick("arec")});
    $("adminInfo").textContent = "Saved. New calls use these lists immediately.";
    await loadCatalog();
  } catch (e) { showError(e); }
}

async function refreshReviews() {
  const task=S.taskId, session=S.token;
  const monitor=task ? await request({method:"GET",url:"/api/tasks/"+task+"/monitor"}) : {events:[],pending:[]};
  if(session!==S.token || task!==S.taskId)return;
  $("liveEvents").replaceChildren(...monitor.events.map(e=>el("li",e.event+" "+e.tool)));
  const box=$("reviewRows");box.replaceChildren();$("reviewCard").hidden=!monitor.pending.length;
  for(const r of monitor.pending){
    const panel=el("section");panel.append(el("strong","Send to "+(r.address||r.target)),el("p",r.reason),el("pre",r.args.body));
    for (const attachment of r.attachments || []) panel.append(el("strong",attachment.name+" (text attachment)"),el("pre",attachment.text));
    for(const [label,choice] of [["Approve send","approve"],["Deny","reject"]]){
      const btn=el("button",label);btn.onclick=async()=>{
        try {const d=await request({method:"POST",url:"/api/approvals/"+r.id+"/"+choice});
          showAlert(d.status==="executed","Email "+d.status,d.decision?.reason||d.status);await refreshReviews();await refreshEvidence();
        }catch(e){showError(e);}
      };panel.append(btn);
    }box.append(panel);
  }
}
let timelineController;
function stopTimeline() { timelineController?.abort(); }
async function startTimeline() {
  stopTimeline();
  if (!S.taskId) return;
  const controller = timelineController = new AbortController();
  try {
    const res = await fetch("/api/tasks/"+S.taskId+"/stream", {signal:controller.signal,headers:{Authorization:"Bearer "+S.token}});
    if (!res.ok) throw Error("Live timeline unavailable.");
    const reader = res.body.getReader();
    while (!controller.signal.aborted) {
      const chunk = await reader.read();
      if (chunk.done) break;
      await refreshReviews();
    }
  } catch(e) { if (!controller.signal.aborted) showError(e); }
}
$("addContact").onclick = async () => {
  try {
    await request({method:"POST",url:"/api/recipients"},{email:$("contactEmail").value.trim()});
    $("contactStatus").textContent = "Recipient requested. Refresh after your Admin approves it.";
  } catch(e) { showError(e); }
};
$("uploadBtn").onclick = async () => {
  const file = $("uploadFile").files[0];
  const status = $("uploadStatus");
  if (!file || !/\.(pdf|txt)$/i.test(file.name) || file.size>2097152) { status.textContent = "Choose a PDF up to 2 MiB or UTF-8 text up to 64 KiB."; return; }
  $("uploadBtn").disabled = true;
  try {
    const res = await fetch("/api/documents?name=" + encodeURIComponent(file.name), {
      method:"POST", headers:{Authorization:"Bearer " + S.token}, body:file
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail);
    status.textContent = file.name + " uploaded. Awaiting Admin approval.";
    $("uploadFile").value = "";
    await loadCatalog();
  } catch (e) { status.textContent = e.message; }
  finally { $("uploadBtn").disabled = false; }
};
$("refreshCatalog").onclick = () => loadCatalog().catch(showError);
$("loginForm").onsubmit = e => { e.preventDefault(); doLogin(); };
$("engine").onchange = syncModelPicker;
$("exportCsv").onclick = async () => {
  try {
    const res = await fetch("/api/audit.csv", { headers: { Authorization: "Bearer " + S.token } });
    if (!res.ok) throw new Error("Export failed (" + res.status + ")");
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "toolgate_audit.csv";
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (e) { showError(e); }
};
$("logout").onclick = async () => { try { await request(API.logout); signOut(); } catch (e) { showError(e); } };
async function guidedExample() {
  await navigate("demo",true);
  const sample=document.querySelector("input[name=file][value=client_feedback]");
  if (!sample) { showError("The sample document is disabled by your workspace Admin."); return; }
  sample.checked=true;
  updateCreateEnabled();
  await createTask();
  if (S.taskId) await runAssistant();
}
$("loadSample").onclick = () => guidedExample().catch(showError);
$("firstDemo").onclick = () => navigate("demo").catch(showError);
$("firstUpload").onclick = () => navigate("documents").catch(showError);
$("recipient").onchange = () => {resetApproval();onRecipientChange();};
$("emailConfirm").oninput = () => {resetApproval();updateCreateEnabled();};
$("fileChecks").addEventListener("change", () => {resetApproval();updateCreateEnabled();});
$("createTask").onclick = createTask;
$("runBtn").onclick = runAssistant;
$("tryTool").onchange = fillTryTargets;
$("tryBtn").onclick = tryCall;
$("demoCalls").onclick = e => {
  if (!e.target.dataset.tool) return;
  if (!S.taskId) { showError("Approve a task first."); return; }
  $("tryTool").value = e.target.dataset.tool;
  fillTryTargets();
  const target = e.target.dataset.target === "selected" ? $("recipient").value : e.target.dataset.target;
  if (!target) { showError("Select and confirm a recipient for this task first."); return; }
  if (![...$("tryTarget").options].some(o => o.value === target)) {
    showError("This target is disabled by your workspace Admin."); return;
  }
  $("tryTarget").value = target;
  tryCall();
};
$("saveAllowed").onclick = saveAllowed;

(async function restore() {
  try {
    const s = JSON.parse(sessionStorage.getItem("tg") || "null");
    if (s && s.t) { S.token = s.t; S.role = s.r; S.username = s.u; await enterApp(); }
  } catch (e) { signOut(); }
})();

$("menuToggle").onclick = () => {
  const open = $("workspaceNav").classList.toggle("expanded");
  $("menuToggle").setAttribute("aria-expanded",String(open));
};
