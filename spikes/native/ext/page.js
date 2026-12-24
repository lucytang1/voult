// `?force` asks the daemon to go straight to the notification fallback.
window.replies = [];
document.getElementById("unlock").addEventListener("click", async () => {
  const force_notification = location.search === "?force";
  window.replies.push(await chrome.runtime.sendMessage({ type: "request_unlock", force_notification }));
});
