window.addEventListener('message', (event) => {
  if (event.origin !== 'https://app.example.org') return;
  document.querySelector('#status').textContent = event.data;
});

export async function login(form) {
  await fetch('/api/login', { method: 'POST', body: form, credentials: 'same-origin' });
  localStorage.setItem('theme', 'dark');
}

// The first only fills a field. The second stays on this site.
export function remember(panel) {
  panel.selection.location = window.location.search;
  window.location.href = '/search?from=' + new URLSearchParams(window.location.search).get('q');
}
