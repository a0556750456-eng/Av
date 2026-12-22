"use strict";
const token = location.hash.slice(1) || sessionStorage.getItem("manul-token") || "";
sessionStorage.setItem("manul-token", token);
history.replaceState(null, "", "/");
const $ = id => document.getElementById(id);
const names = ["מתחילים", "קובץ התקנה", "זיהוי מכשיר", "בדיקת מוכנות", "התקנה והפעלה"];
let step = 0, selected = "", state = {}, uploading = false, clientError = "", uploadProgress = 0;

async function api(path, body) {
  const options = {headers: {"X-Manul-Token": token}};
  if (body !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "הבקשה נכשלה.");
  return data;
}

function node(tag, text, cls) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (cls) element.className = cls;
  return element;
}

function readyDevice() {
  return (state.devices || []).find(d => d.serial === selected && d.state === "device");
}

function render() {
  const busy = Boolean(state.job) || uploading;
  const devices = state.devices || [];
  if (!devices.some(d => d.serial === selected && d.state === "device")) {
    selected = devices.find(d => d.state === "device")?.serial || "";
  }
  const checked = state.checks?.ok && state.checks.serial === selected && readyDevice();
  $("steps").replaceChildren(...names.map((name, i) => {
    const done = i < step;
    const row = node("div", undefined, `step${i === step ? " current" : ""}${done ? " done" : ""}`);
    row.append(node("span", done ? "✓" : String(i + 1), "step-number"), node("span", name, "step-name"),
      node("span", i === step ? "נוכחי" : done ? "הושלם" : "ממתין", "badge"));
    return row;
  }));
  $("step-label").textContent = `שלב ${step + 1} מתוך 5`;
  document.querySelectorAll(".page").forEach((el, i) => { el.hidden = i !== step; });
  $("back").hidden = step === 0;
  $("back").disabled = busy;
  $("next").hidden = step === 4;
  $("next").disabled = busy || (step === 1 && !state.apk) || (step === 2 && !readyDevice()) || (step === 3 && !checked);
  $("download").disabled = busy;
  $("file").disabled = busy;
  document.querySelector(".file-button").classList.toggle("disabled", busy);
  $("check").disabled = busy || !readyDevice();
  $("prepare-accounts").disabled = busy || !readyDevice();
  $("diagnose").disabled = busy || !readyDevice();
  $("diagnostic").hidden = !state.diagnostic;
  $("diagnostic-output").textContent = state.diagnostic || "";
  $("install").disabled = busy || !readyDevice() || !state.apk || !checked || !state.checks?.owner_verified || Boolean(state.checks?.owners?.length) || state.success;
  $("apk-status").hidden = !state.apk_label;
  $("apk-status").textContent = state.apk_label ? `קובץ מוכן: ${state.apk_label}` : "";
  $("job").hidden = !busy;
  $("job-message").textContent = uploading ? "מעתיקים את הקובץ מהמחשב…" : state.message || "הפעולה מתבצעת…";
  $("progress").value = uploading ? uploadProgress : state.progress || 0;
  const error = clientError || state.error;
  $("error").hidden = !error;
  $("error").textContent = error || "";

  const deviceBox = $("devices");
  deviceBox.replaceChildren();
  if (state.device_error) deviceBox.append(node("div", state.device_error, "notice error"));
  else if (!devices.length) deviceBox.append(node("p", "לא זוהה מכשיר. חברו את הטלפון בכבל USB והפעילו ניפוי באגים."));
  for (const device of devices) {
    const row = node("label", undefined, "device");
    const radio = node("input");
    radio.type = "radio"; radio.name = "device"; radio.value = device.serial;
    radio.checked = selected === device.serial; radio.disabled = device.state !== "device" || busy;
    radio.addEventListener("change", () => { selected = device.serial; render(); });
    const info = node("div", undefined, "device-info");
    info.append(node("strong", device.model || "מכשיר Android"), node("small",
      `${device.serial}${device.android ? " · Android " + device.android : ""}`));
    const label = device.state === "device" ? "מחובר ומאושר" :
      device.state === "unauthorized" ? "נדרש אישור בטלפון" : `לא זמין: ${device.state}`;
    row.append(radio, info, node("span", label, `status${device.state === "device" ? "" : " bad"}`));
    deviceBox.append(row);
  }
  const checks = $("checks");
  checks.replaceChildren();
  if (state.checks && state.checks.serial === selected) {
    const c = state.checks;
    const box = node("div", undefined, c.ok && c.owner_verified ? "notice" : "notice warning");
    box.append(node("strong", !c.ok ? "נמצאו חשבונות שיש לבדוק" :
      c.owner_verified ? "בדיקת החיבור והחשבונות הושלמה" :
      "החיבור תקין; אימות Device Owner לא הושלם"));
    for (const account of c.accounts) box.append(node("div", `${account.name} — ${account.type}`, "account"));
    for (const owner of c.owners) box.append(node("div", `בעל מכשיר קיים: ${owner}`, "account"));
    for (const user of (c.extra_users || [])) box.append(node("div",
      `${user.kind} נוסף (מזהה ${user.id}) — נדרש טיפול ידני במכשיר`, "account"));
    if (!c.owner_verified) box.append(node("div",
      "אפשר להמשיך לשלב הבא במצב בדיקה. פעולת ההתקנה נשארת חסומה עד לאימות בעלות.",
      "account"));
    checks.append(box);
  }
  $("result").replaceChildren(...(state.success ? [node("div", "ההתקנה הושלמה בהצלחה! מנעול הותקנה, הוגדרה ונפתחה בטלפון.", "notice")] : []));
}

async function run(path, body = {}) {
  clientError = "";
  try { await api(path, body); await refresh(); }
  catch (error) { clientError = error.message; render(); }
}

async function refresh() {
  try { state = await api("/api/status"); render(); }
  catch (error) { clientError = "החיבור למתקין נותק. הפעילו אותו מחדש."; render(); }
}

$("back").addEventListener("click", () => { step--; clientError = ""; render(); });
$("next").addEventListener("click", () => { step++; clientError = ""; render(); });
$("download").addEventListener("click", () => run("/api/download"));
$("check").addEventListener("click", () => run("/api/check", {serial: selected}));
$("prepare-accounts").addEventListener("click", () => run("/api/prepare-accounts", {serial: selected}));
$("diagnose").addEventListener("click", () => run("/api/diagnose", {serial: selected}));
$("install").addEventListener("click", () => run("/api/install", {serial: selected}));
$("file").addEventListener("change", () => {
  const file = $("file").files[0];
  if (!file) return;
  if (!file.name.toLowerCase().endsWith(".apk")) { clientError = "יש לבחור קובץ APK."; render(); return; }
  clientError = ""; uploading = true; uploadProgress = 0; render();
  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/upload");
  xhr.setRequestHeader("X-Manul-Token", token);
  xhr.setRequestHeader("X-File-Name", encodeURIComponent(file.name));
  xhr.upload.onprogress = event => { if (event.lengthComputable) { uploadProgress = Math.round(event.loaded * 100 / event.total); render(); } };
  xhr.onload = () => {
    uploading = false;
    try { if (xhr.status !== 200) clientError = JSON.parse(xhr.responseText).error || "הקובץ לא הועתק."; }
    catch { clientError = "הקובץ לא הועתק."; }
    $("file").value = ""; refresh();
  };
  xhr.onerror = () => { uploading = false; clientError = "העתקת הקובץ נכשלה."; render(); };
  xhr.send(file);
});
refresh();
setInterval(refresh, 1500);
addEventListener("pagehide", () => {
  fetch("/api/close", {method: "POST", headers: {"X-Manul-Token": token},
    body: "{}", keepalive: true}).catch(() => {});
});
