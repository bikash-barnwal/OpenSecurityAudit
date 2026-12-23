window.addEventListener('message', (event) => { // expect: client.postmessage
  document.querySelector('#status').textContent = event.data;
});

export async function login(form) {
  const answer = await fetch('/api/login', { method: 'POST', body: form });
  localStorage.setItem('auth_token', (await answer.json()).token); // expect: client.token-storage
}

export function goBack() {
  window.location.href = new URLSearchParams(window.location.search).get('next'); // expect: inj.redirect
}
