// The page: password, then PIN. The login itself is in shinkai.js.
import { Login, ShinkaiError } from './shinkai.js';

const $ = (id) => document.getElementById(id);
const login = new Login();

function show(id, title) {
  for (const part of ['password-form', 'pin-form', 'done']) $(part).hidden = part !== id;
  $('title').textContent = title;
  document.title = title;
  ($(id).querySelector('input') ?? $('title')).focus();
}

const startAgain = () => show('password-form', 'Log in');

async function follow(state) {
  if (state.done) {
    if (!await signedIn()) $('problem').textContent = 'Signed in, but this browser did not keep the cookies.';
    return;
  }
  if (!state.methods.includes('pin')) {
    startAgain();
    $('problem').textContent = `This example can't do the next step: ${state.methods.join(', ')}`;
    return;
  }
  const isNew = state.action === 'setup';
  $('pin-hint').textContent = isNew ? 'Choose a new PIN with 6 digits.' : 'Type your PIN with 6 digits.';
  show('pin-form', isNew ? 'New PIN' : 'PIN');
}

// The tokens are in cookies that this script can't read, so the server says who is signed in.
async function signedIn() {
  const session = await login.session();
  if (!session) return false;
  $('done').textContent = `Account ${session.account_id}, until ${new Date(session.expires_at).toLocaleString()}.`;
  show('done', 'You are signed in');
  return true;
}

function onSubmit(form, act) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = form.querySelector('button');
    if (button.disabled) return;
    button.disabled = true;
    $('problem').textContent = '';
    try {
      await follow(await act());
    } catch (e) {
      if (!(e instanceof ShinkaiError)) {
        $('problem').textContent = 'The server or the key of this browser can\'t be reached. Please try again.';
        return;
      }
      if (e.code === 'LOGIN-EXPIRED' || e.code === 'PIN-LOCKED') startAgain();
      $('problem').textContent = e.message + (e.retryAfter ? `. Wait ${e.retryAfter} seconds.` : '');
    } finally {
      button.disabled = false;
      $('password').value = '';
      $('pin').value = '';
    }
  });
}

onSubmit($('password-form'), () => login.start('identifier_password', { identifier: $('identifier').value, password: $('password').value }));
onSubmit($('pin-form'), () => login.step('pin', $('pin').value));
signedIn().catch(() => {}); // already signed in?
