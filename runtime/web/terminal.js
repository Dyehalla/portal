export function terminalScreen({$, api, localServiceSettings, serviceDataAvailable, session}) {
  const settings = localServiceSettings("terminal", {
    endpoint: "local-terminal",
    field: "user",
    confirmation: "Пользователь терминала сохранён",
  });
  let terminalSocket = null;
  let terminalInstance = null;
  let terminalOpening = false;

  function terminalStatus(message, error = false) {
    $("terminal-status").textContent = message;
    $("terminal-status").classList.toggle("error", error);
  }
  function updateControls() {
    $("terminal-open").disabled =
      !!terminalSocket || terminalOpening || !serviceDataAvailable() ||
      !$("terminal-device").value;
  }

  function closeTerminal() {
    if (terminalSocket) {
      if (terminalSocket.readyState === WebSocket.OPEN) terminalSocket.send(JSON.stringify({ type: "close" }));
      terminalSocket.close();
      terminalSocket = null;
    }
    if ($("terminal-close")) $("terminal-close").disabled = true;
    updateControls();
  }
  async function openTerminal(event) {
    event.preventDefault();
    if (!serviceDataAvailable() || terminalSocket || terminalOpening) return;
    const deviceId = $("terminal-device").value;
    if (!deviceId) return;
    const openingSession = session();
    terminalOpening = true;
    updateControls();
    terminalStatus("Проверяем разрешение и прямой путь…");
    try {
      const data = await api("terminal/session", { device_id: deviceId });
      if (openingSession !== session() || $("terminal-device").value !== deviceId) return;
      if (!terminalInstance) {
        terminalInstance = new window.Terminal({ convertEol: true, cursorBlink: true });
        terminalInstance.open($("terminal-screen"));
        terminalInstance.onResize(({ cols, rows }) => {
          if (terminalSocket?.readyState === WebSocket.OPEN)
            terminalSocket.send(JSON.stringify({ type: "resize", cols, rows }));
        });
        terminalInstance.onData((data) => {
          if (terminalSocket?.readyState === WebSocket.OPEN) terminalSocket.send(new TextEncoder().encode(data));
        });
      }
      terminalInstance.clear();
      const protocol = location.protocol === "https:" ? "wss:" : "ws:";
      const socket = new WebSocket(`${protocol}//${location.host}/api/v1/terminal/ws`);
      let hadError = false;
      terminalSocket = socket;
      socket.binaryType = "arraybuffer";
      socket.onopen = () => {
        socket.send(JSON.stringify({ type: "open", ticket: data.ticket, cols: terminalInstance.cols, rows: terminalInstance.rows }));
        terminalStatus("Подключение…");
        $("terminal-close").disabled = false;
        terminalInstance.focus();
      };
      socket.onmessage = (event) => {
        if (typeof event.data === "string") {
          try {
            const message = JSON.parse(event.data);
            if (message.type === "status") terminalStatus(message.status === "connected" ? "Подключено" : message.status);
            else if (message.type === "stderr") terminalInstance.write(message.data);
            else if (message.type === "exit") { terminalStatus(`Сессия завершена (код ${message.status})`, message.status !== 0); closeTerminal(); }
            else if (message.type === "error") { hadError = true; terminalStatus(message.message, true); closeTerminal(); }
          } catch { terminalInstance.write(event.data); }
        } else terminalInstance.write(new Uint8Array(event.data));
      };
      socket.onclose = () => {
        if (terminalSocket === socket) {
          terminalSocket = null;
          $("terminal-close").disabled = true;
          updateControls();
          if (!hadError) terminalStatus("Сессия закрыта");
        }
      };
      socket.onerror = () => { hadError = true; terminalStatus("WebSocket терминала недоступен", true); };
    } catch (error) {
      if (openingSession === session()) terminalStatus(error.message, true);
    } finally {
      terminalOpening = false;
      updateControls();
    }
  }

  $("terminal-form").addEventListener("submit", openTerminal);
  $("terminal-device").addEventListener("change", updateControls);
  $("terminal-close").addEventListener("click", () => {
    closeTerminal();
    terminalStatus("Сессия закрыта");
  });

  return {
    id: "terminal",
    name: "Удалённый терминал",
    render: settings.render,
    reset() {
      closeTerminal();
      settings.reset();
    },
    updateControls,
    unavailable() {
      if (!terminalSocket) terminalStatus("Терминал недоступен", true);
    },
  };
}
