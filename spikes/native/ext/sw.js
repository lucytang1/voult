// One native port, kept open (plan 10.1); replies go back to the asking page.
let port;
const pending = new Map();
let nextId = 1;

function connect() {
  port = chrome.runtime.connectNative("app.voult.host");
  port.onMessage.addListener((reply) => {
    pending.get(reply.id)?.(reply);
    pending.delete(reply.id);
  });
  port.onDisconnect.addListener(() => {
    const error = chrome.runtime.lastError?.message ?? "disconnected";
    console.warn("native port closed:", error);
    pending.forEach((respond) => respond({ type: "error", error }));
    pending.clear();
    port = undefined;
  });
}

chrome.runtime.onMessage.addListener((message, _sender, respond) => {
  if (!port) connect();
  const id = nextId++;
  pending.set(id, respond);
  port.postMessage({ ...message, id });
  return true;
});
