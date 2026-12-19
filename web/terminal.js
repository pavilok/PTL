"use strict";

(() => {
  const el = (id) => document.getElementById(id);
  const id = new URLSearchParams(location.search).get("id");
  const endpoint = "/api/runs/" + encodeURIComponent(id || "");
  const openStates = new Set(["investigating", "returned", "submitted", "approved"]);
  const stage = {assigned:"Задание назначено", investigating:"Расследование", submitted:"Отчёт на проверке",
    returned:"Отчёт возвращён", approved:"Реагирование", completed:"Занятие завершено", failed:"Занятие завершено"};
  let run = null, accountId = null, knownAccount = null, storeKey = "", busy = false, refreshing = false;
  let history = [], entries = [], position = 0, pendingInput = "", openedFile = "", original = "";
  const editor = el("editor");
  const input = el("command");
  const bytes = new TextEncoder();

  async function api(path, data) {
    const options = {credentials:"same-origin", cache:"no-store"};
    if (data !== undefined) Object.assign(options, {method:"POST",
      headers:{"Content-Type":"application/json"}, body:JSON.stringify(data)});
    const response = await fetch(path, options);
    if (!response.ok) {
      let detail = "Ошибка запроса (" + response.status + ")";
      try { detail = (await response.json()).detail || detail; } catch {}
      const error = new Error(detail);
      error.status = response.status;
      throw error;
    }
    return response.json();
  }

  function persist() {
    if (!storeKey) return;
    try { sessionStorage.setItem(storeKey, JSON.stringify({history,entries})); } catch {}
  }

  function appendEntry(item) {
    const block = document.createElement("div");
    block.className = "entry";
    const typed = document.createElement("pre");
    typed.className = "typed";
    typed.textContent = "$ " + item.command;
    block.append(typed);
    if (item.output) {
      const text = document.createElement("pre");
      text.textContent = item.output;
      block.append(text);
    }
    el("output").append(block);
  }

  function write(command, output) {
    const item = {command,output:String(output || "")};
    entries.push(item);
    let size = entries.reduce((sum,e) => sum + e.command.length + e.output.length, 0);
    while (entries.length > 1 && (entries.length > 90 || size > 200000)) {
      const removed = entries.shift();
      size -= removed.command.length + removed.output.length;
      el("output").firstElementChild?.remove();
    }
    appendEntry(item);
    el("scroll").scrollTop = el("scroll").scrollHeight;
    persist();
  }

  function restoreHistory(uid) {
    storeKey = "ptl:terminal:v1:" + uid + ":" + id;
    history = [];
    entries = [];
    el("output").replaceChildren();
    try {
      const saved = JSON.parse(sessionStorage.getItem(storeKey) || "{}");
      if (Array.isArray(saved.history)) history = saved.history.filter(e => typeof e === "string").slice(-100);
      if (Array.isArray(saved.entries)) entries = saved.entries.filter(e =>
        e && typeof e.command === "string" && typeof e.output === "string").slice(-90);
    } catch {}
    entries.forEach(appendEntry);
    position = history.length;
    el("scroll").scrollTop = el("scroll").scrollHeight;
  }

  function clearScreen() {
    entries = [];
    el("output").replaceChildren();
    persist();
  }

  function usable() {
    if (!run || !openStates.has(run.state)) return false;
    if (run.mode === "exam" && ["investigating","returned"].includes(run.state) && run.deadline) {
      return Date.parse(run.deadline) > Date.now();
    }
    return true;
  }

  function controls() {
    const ready = !busy && usable();
    input.disabled = !ready;
    el("send").disabled = !ready;
    el("paste").disabled = !ready;
    el("save").disabled = busy || !run || run.state !== "approved" || openedFile === "brief.txt";
    el("buffer").readOnly = !run || run.state !== "approved" || openedFile === "brief.txt";
  }

  function displayRun() {
    el("workarea").hidden = false;
    el("title").textContent = run.title;
    document.title = run.title + " · Терминал PTL";
    el("access").textContent = run.state === "approved" ? "Запись разрешена" :
      (usable() ? "Только чтение" : "Терминал закрыт");
    el("access").classList.toggle("write", run.state === "approved");
    const deadline = run.deadline && ["investigating","returned"].includes(run.state)
      ? " · Сдача до " + new Date(run.deadline).toLocaleTimeString("ru-RU",{hour:"2-digit",minute:"2-digit"}) : "";
    el("status").textContent = (stage[run.state] || "") + deadline;
    el("hints").hidden = run.mode !== "training" || !run.guide;
    el("guide").textContent = run.mode === "training" ? run.guide : "";
    controls();
  }

  function hideSession(message) {
    run = null;
    accountId = null;
    storeKey = "";
    history = [];
    entries = [];
    openedFile = "";
    original = "";
    input.value = "";
    el("buffer").value = "";
    el("output").replaceChildren();
    if (editor.open) editor.close();
    el("workarea").hidden = true;
    el("title").textContent = "Учебный терминал";
    el("access").textContent = "Сеанс закрыт";
    el("status").textContent = message;
    controls();
  }

  async function refresh() {
    if (refreshing) return;
    refreshing = true;
    try {
      const {user} = await api("/api/me");
      if (!user || user.role !== "student") {
        hideSession(user ? "Терминал доступен владельцу задания." : "Войдите в кабинет обучающегося.");
        return;
      }
      if (knownAccount !== null && knownAccount !== user.id) hideSession("Учётная запись изменилась.");
      knownAccount = user.id;
      const latest = await api(endpoint);
      const initial = accountId !== user.id;
      accountId = user.id;
      run = latest;
      if (initial) restoreHistory(accountId);
      displayRun();
      if (initial && usable()) input.focus();
    } catch (e) {
      if (!run || [401,403,404].includes(e.status)) hideSession(e.message);
      else el("status").textContent = e.message;
    } finally { refreshing = false; }
  }

  async function send(command) {
    const result = await api(endpoint + "/terminal", {command});
    return result.output;
  }

  async function openEditor(name) {
    if (!/^[\w.-]{1,120}$/.test(name)) throw new Error("Укажите одно имя файла из рабочего каталога.");
    const names = (await send("ls")).split("\n");
    if (!names.includes(name)) throw new Error("Файл не найден в рабочем каталоге.");
    const value = await send("cat " + name);
    openedFile = name;
    original = value;
    el("editorTitle").textContent = name;
    el("buffer").value = value;
    el("editStatus").textContent = run.state === "approved" && name !== "brief.txt"
      ? "Ctrl+S — сохранить" : "Только чтение";
    controls();
    editor.showModal();
    el("buffer").focus();
    return "Открыт редактор.";
  }

  el("commandForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    const command = input.value.trim();
    if (!command || busy || !usable()) return;
    if (history.at(-1) !== command) history.push(command);
    history = history.slice(-100);
    position = history.length;
    pendingInput = "";
    input.value = "";
    busy = true;
    controls();
    try {
      if (command === "clear") clearScreen();
      else {
        const edit = /^nano(?:\s+(.*))?$/.exec(command);
        write(command, edit ? await openEditor((edit[1] || "").replace(/^\/etc\/ptl\/work\//,"")) : await send(command));
      }
    } catch (e) {
      write(command, e.message);
      if ([401,403,404,409].includes(e.status)) await refresh();
    } finally {
      busy = false;
      controls();
      if (!editor.open && usable()) input.focus();
    }
  });

  el("editForm").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || run?.state !== "approved" || !openedFile || el("buffer").readOnly) return;
    const value = el("buffer").value;
    if (bytes.encode(value).length > 8192) {
      el("editStatus").textContent = "Файл должен занимать до 8192 байт."; return;
    }
    busy = true;
    controls();
    try {
      const answer = await send("save " + openedFile + "\n" + value);
      if (!answer.startsWith("Сохранено")) { el("editStatus").textContent = answer; return; }
      original = value;
      write("nano " + openedFile, answer);
      editor.close();
    } catch (e) {
      el("editStatus").textContent = e.message;
      if ([401,403,404,409].includes(e.status)) await refresh();
    } finally { busy = false; controls(); if (!editor.open && usable()) input.focus(); }
  });

  function closeEditor() {
    if (busy) return;
    if (el("buffer").value !== original && !window.confirm("Закрыть файл без сохранения изменений?")) return;
    editor.close();
  }
  editor.addEventListener("cancel", e => { e.preventDefault(); closeEditor(); });
  editor.addEventListener("close", () => { openedFile = ""; original = ""; el("buffer").value = ""; if (usable()) input.focus(); });
  editor.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") { e.preventDefault(); el("editForm").requestSubmit(); }
  });
  el("closeEdit").addEventListener("click", closeEditor);
  input.addEventListener("keydown", e => {
    if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
    if (!history.length) return;
    e.preventDefault();
    if (position === history.length) pendingInput = input.value;
    position = Math.max(0, Math.min(history.length, position + (e.key === "ArrowUp" ? -1 : 1)));
    input.value = position === history.length ? pendingInput : history[position];
    input.setSelectionRange(input.value.length,input.value.length);
  });
  el("clear").addEventListener("click", () => { clearScreen(); if (usable()) input.focus(); });
  el("copy").addEventListener("click", async () => {
    const selection = document.getSelection();
    const selected = selection && el("output").contains(selection.anchorNode) ? selection.toString() : "";
    const text = selected || entries.map(e => "$ " + e.command + "\n" + e.output).join("\n");
    if (!text) { el("status").textContent = "Вывод пока пуст."; return; }
    try {
      await navigator.clipboard.writeText(text);
      el("status").textContent = "Вывод скопирован.";
    } catch {
      if (!selected && selection) {
        const range = document.createRange();
        range.selectNodeContents(el("output")); selection.removeAllRanges(); selection.addRange(range);
      }
      el("status").textContent = "Нажмите Ctrl+C для копирования выделенного текста.";
    }
  });
  el("paste").addEventListener("click", async () => {
    if (!usable()) return;
    input.focus();
    try {
      const value = await navigator.clipboard.readText();
      input.setRangeText(value.replace(/[\r\n]+/g," "), input.selectionStart, input.selectionEnd,"end");
    } catch { el("status").textContent = "Нажмите Ctrl+V для вставки в командную строку."; }
  });

  if (!id || !/^\d+$/.test(id)) { hideSession("Откройте терминал из своего задания."); return; }
  el("back").href = "/#run/" + id;
  el("back").textContent = "← К заданию";
  window.addEventListener("focus", refresh);
  window.addEventListener("pageshow", refresh);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
  window.setInterval(() => { if (!document.hidden && !busy) refresh(); }, 20000);
  refresh();
})();
