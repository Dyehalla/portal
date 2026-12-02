export function filesScreen({$, api, showError, toast, serviceDataAvailable, session, token}) {
  let filePath = [];
  let fileListing = null;

  function updateControls() {
    const unavailable = !serviceDataAvailable() || !$("files-device").value;
    for (const id of ["files-refresh", "files-upload", "files-mkdir"]) $(id).disabled = unavailable;
    $("files-up").disabled = unavailable || !filePath.length;
  }

  function resetFiles() {
    fileListing?.abort();
    fileListing = null;
    filePath = [];
    $("files-list").replaceChildren();
    $("files-breadcrumbs").replaceChildren();
  }
  function fileStatus(message, error = false) {
    $("files-status").textContent = message;
    $("files-status").classList.toggle("error", error);
  }
  function fileUrl(device, path = filePath) {
    const encoded = path.map((part) => encodeURIComponent(part)).join("/");
    return `/api/v1/files/${encodeURIComponent(device)}/${encoded}`;
  }
  async function filesRequest(method, path = filePath, body = undefined, headers = {}, signal) {
    const device = $("files-device").value;
    if (!device || !serviceDataAvailable()) throw new Error("Файловый сервис недоступен");
    const response = await fetch(fileUrl(device, path), {
      method,
      headers: { Authorization: `Bearer ${token()}`, ...headers },
      body,
      cache: "no-store",
      credentials: "omit",
      signal,
    });
    if (!response.ok && response.status !== 207) {
      const text = await response.text().catch(() => "");
      throw new Error(text || `Ошибка File Explorer: HTTP ${response.status}`);
    }
    return response;
  }
  function renderFileBreadcrumbs() {
    const target = $("files-breadcrumbs");
    target.replaceChildren();
    const root = document.createElement("button"); root.className = "text-link plain-button"; root.textContent = "/"; root.onclick = () => { filePath = []; loadFiles(); }; target.append(root);
    filePath.forEach((part, index) => { target.append(document.createTextNode(" / ")); const button = document.createElement("button"); button.className = "text-link plain-button"; button.textContent = part; button.onclick = () => { filePath = filePath.slice(0, index + 1); loadFiles(); }; target.append(button); });
  }
  async function loadFiles() {
    const device = $("files-device").value;
    if (!device || !serviceDataAvailable()) return;
    fileListing?.abort();
    const listing = new AbortController();
    fileListing = listing;
    fileStatus("Получаем каталог…");
    renderFileBreadcrumbs();
    updateControls();
    try {
      // Без заголовка Depth сервер трактует PROPFIND как Depth: 0 и отдаёт
      // только сам каталог — список файлов оставался пустым.
      const response = await filesRequest("PROPFIND", filePath, undefined, { Depth: "1" }, listing.signal);
      const xml = new DOMParser().parseFromString(await response.text(), "application/xml");
      if (fileListing !== listing) return;
      if (xml.querySelector("parsererror")) throw new Error("Некорректный ответ WebDAV");
      const rows = [...xml.getElementsByTagNameNS("DAV:", "response")].map((item) => {
        const href = item.getElementsByTagNameNS("DAV:", "href")[0]?.textContent || "";
        const name = decodeURIComponent(href.replace(/\/$/, "").split("/").pop() || "");
        const directory = !!item.getElementsByTagNameNS("DAV:", "collection")[0];
        return { name, directory };
      }).filter((item, index) => index > 0 && item.name).sort((a, b) => Number(b.directory) - Number(a.directory) || a.name.localeCompare(b.name, "ru"));
      const list = $("files-list"); list.replaceChildren();
      for (const item of rows) {
        const row = document.createElement("div"); row.className = "device-row"; row.setAttribute("role", "row");
        const name = document.createElement("button"); name.className = "text-link plain-button"; name.textContent = `${item.directory ? "📁" : "📄"} ${item.name}`;
        if (item.directory) name.onclick = () => { filePath.push(item.name); loadFiles(); };
        else name.onclick = async () => { const download = await filesRequest("GET", [...filePath, item.name]); const blob = await download.blob(); const link = document.createElement("a"); link.href = URL.createObjectURL(blob); link.download = item.name; link.click(); URL.revokeObjectURL(link.href); };
        row.append(name);
        if (item.directory) { const open = document.createElement("span"); open.className = "muted"; open.textContent = "Каталог"; row.append(open); }
        const actions = document.createElement("span"); actions.className = "row-actions";
        const rename = document.createElement("button"); rename.className = "text-link plain-button"; rename.textContent = "Переименовать"; rename.onclick = async () => { const next = window.prompt("Новое имя", item.name); if (!next || next === item.name || /[\\/]/.test(next)) return; try { await filesRequest("MOVE", [...filePath, item.name], undefined, { Destination: `/${[...filePath, next].map(encodeURIComponent).join("/")}` }); loadFiles(); } catch (error) { fileStatus(error.message, true); } };
        const remove = document.createElement("button"); remove.className = "text-link plain-button"; remove.textContent = "Удалить"; remove.onclick = async () => { if (!window.confirm(`Удалить «${item.name}»?`)) return; try { await filesRequest("DELETE", [...filePath, item.name]); loadFiles(); } catch (error) { fileStatus(error.message, true); } };
        actions.append(rename, remove); row.append(actions);
        list.append(row);
      }
      fileStatus(`${rows.length} объектов`);
    } catch (error) {
      if (fileListing === listing) fileStatus(error.message, true);
    } finally {
      if (fileListing === listing) fileListing = null;
    }
  }
  $("files-settings-open").addEventListener("click", async () => {
    const current = session();
    const button = $("files-settings-open");
    button.disabled = true;
    try {
      const settings = await api("local-files");
      if (current !== session()) return;
      $("files-root").value = settings.root_dir;
      $("files-root").readOnly = false;
      $("files-settings-save").disabled = false;
      $("files-settings-close").disabled = false;
      showError($("files-settings-error"), "");
      $("files-settings-dialog").showModal();
    } catch (error) {
      if (current === session()) toast(error.message, true);
    } finally {
      if (current === session()) button.disabled = false;
    }
  });
  $("files-settings-close").addEventListener("click", () => $("files-settings-dialog").close());
  $("files-settings-dialog").addEventListener("cancel", (event) => {
    if ($("files-settings-save").disabled) event.preventDefault();
  });
  $("files-settings-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const save = $("files-settings-save");
    if (save.disabled) return;
    const input = $("files-root");
    const close = $("files-settings-close");
    const current = session();
    save.disabled = close.disabled = input.readOnly = true;
    showError($("files-settings-error"), "");
    try {
      await api("local-files", { root_dir: input.value });
      if (current !== session()) return;
      $("files-settings-dialog").close();
      toast("Папка обмена сохранена");
    } catch (error) {
      if (current === session()) showError($("files-settings-error"), error.message);
    } finally {
      if (current === session()) save.disabled = close.disabled = input.readOnly = false;
    }
  });
  $("files-device").addEventListener("change", () => {
    resetFiles();
    updateControls();
    if ($("files-device").value) loadFiles();
    else fileStatus("Выберите устройство с доступным файловым сервисом.");
  });
  $("files-refresh").addEventListener("click", () => loadFiles());
  $("files-up").addEventListener("click", () => { if (filePath.length) { filePath.pop(); loadFiles(); } });
  $("files-upload").addEventListener("change", async (event) => {
    const file = event.target.files?.[0]; if (!file || !$("files-device").value) return;
    try { fileStatus(`Загрузка ${file.name}…`); await filesRequest("PUT", [...filePath, file.name], file, { "Content-Type": "application/octet-stream" }); fileStatus("Файл загружен"); loadFiles(); }
    catch (error) { fileStatus(error.message, true); }
    finally { event.target.value = ""; }
  });
  $("files-mkdir").addEventListener("click", async () => {
    const name = window.prompt("Имя каталога"); if (!name || /[\\/]/.test(name)) return;
    try { await filesRequest("MKCOL", [...filePath, name]); loadFiles(); } catch (error) { fileStatus(error.message, true); }
  });


  return {
    id: "files",
    name: "File Explorer",
    updateControls,
    render(snapshot) {
      $("files-settings-open").hidden = !snapshot.files?.enabled;
    },
    reset() {
      resetFiles();
      $("files-settings-dialog").close();
      $("files-settings-open").disabled = false;
      $("files-root").value = "";
    },
    unavailable() {
      resetFiles();
      fileStatus("Файловый сервис недоступен", true);
    },
  };
}
