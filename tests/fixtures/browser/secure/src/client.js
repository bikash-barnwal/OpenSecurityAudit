window.addEventListener('message', (event) => {
  if (event.origin !== 'https://app.example.org') return;
  document.querySelector('#status').textContent = event.data;
});

export async function login(form) {
  await fetch('/api/login', { method: 'POST', body: form, credentials: 'same-origin' });
  localStorage.setItem('theme', 'dark');
}
