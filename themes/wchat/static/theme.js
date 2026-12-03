// The look chosen on the chat page, light or dark, set before the page
// draws so it never flashes the other one. Nothing chosen follows the device.
(function () {
  try {
    var t = localStorage.getItem('chat.theme');
    if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  } catch (_) { /* private mode */ }
})();
