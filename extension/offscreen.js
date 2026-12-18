// Clears the clipboard on request from the service worker. Without the
// clipboardRead permission we can't check what's there, so this clears
// whatever was copied last; the popup setting turns it off.
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || msg?.target !== 'offscreen' || msg.type !== 'clear-clipboard') return;
  const onCopy = (e) => {
    e.clipboardData.setData('text/plain', '');
    e.preventDefault();
  };
  document.addEventListener('copy', onCopy, { once: true });
  document.execCommand('copy');
  reply(true);
});
