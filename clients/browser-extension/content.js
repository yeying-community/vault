function setInputValue(input, value) {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  setter.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
  input.dispatchEvent(new Event('change', { bubbles: true }));
}

function visibleInputs() {
  return Array.from(document.querySelectorAll('input')).filter((input) => {
    const style = window.getComputedStyle(input);
    return style.display !== 'none' && style.visibility !== 'hidden' && input.offsetParent !== null;
  });
}

function findUsernameInput(passwordInput) {
  const autocomplete = visibleInputs().find((input) =>
    /username|email|current-password|login/i.test(input.getAttribute('autocomplete') || '')
  );
  if (autocomplete) return autocomplete;

  const scope = passwordInput.form || document;
  const candidates = Array.from(scope.querySelectorAll('input')).filter((input) => {
    const type = (input.getAttribute('type') || 'text').toLowerCase();
    return ['text', 'email', 'tel'].includes(type);
  });
  if (!candidates.length) return null;
  const passwordIndex = Array.from(scope.querySelectorAll('input')).indexOf(passwordInput);
  return candidates.filter((input) => Array.from(scope.querySelectorAll('input')).indexOf(input) < passwordIndex).pop() || candidates[0];
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type !== 'YEYING_VAULT_FILL') return false;
  const passwords = visibleInputs().filter((input) => (input.getAttribute('type') || '').toLowerCase() === 'password');
  const passwordInput = passwords[0];
  if (!passwordInput) {
    sendResponse({ ok: false, error: '当前页面没有可填充的密码输入框' });
    return false;
  }
  const usernameInput = findUsernameInput(passwordInput);
  if (usernameInput && message.username) setInputValue(usernameInput, message.username);
  if (message.password) setInputValue(passwordInput, message.password);
  sendResponse({ ok: true });
  return false;
});
