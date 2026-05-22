function showAlert(element, type, message) {
  if (!element) {
    return;
  }

  element.hidden = false;
  element.className = `alert ${type}`;
  element.textContent = message;
}

function clearAlert(element) {
  if (!element) {
    return;
  }

  element.hidden = true;
  element.className = 'alert';
  element.textContent = '';
}

async function readJson(response) {
  const payload = await response.json().catch(() => null);

  if (!response.ok) {
    const message = payload && payload.message ? payload.message : 'Request failed.';
    const error = new Error(message);
    error.payload = payload;
    throw error;
  }

  return payload;
}

function setLoadingState(button, loadingText, restoreText) {
  if (!button) {
    return () => {};
  }

  const previousText = restoreText || button.textContent;
  button.disabled = true;
  button.textContent = loadingText;

  return () => {
    button.disabled = false;
    button.textContent = previousText;
  };
}

async function submitRegistration(event) {
  event.preventDefault();

  const form = event.currentTarget;
  const alertBox = document.getElementById('registerAlert');
  const submitButton = form.querySelector('button[type="submit"]');
  const restoreButton = setLoadingState(submitButton, 'Creating account...');
  const twofaSection = document.getElementById('twofaSetup');
  const qrImage = document.getElementById('twofaQr');
  const secretText = document.getElementById('twofaSecret');

  clearAlert(alertBox);
  if (twofaSection) {
    twofaSection.hidden = true;
  }

  const formData = new FormData(form);
  const payload = {
    username: formData.get('username'),
    email: formData.get('email'),
    password: formData.get('password'),
    enable2fa: formData.get('enable2fa') === 'on'
  };

  try {
    const response = await fetch('/auth/register', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload)
    });

    const data = await readJson(response);
    showAlert(alertBox, 'success', data.message || 'Registration successful.');
    form.reset();

    if (data.twofaSetup && qrImage && secretText && twofaSection) {
      qrImage.src = data.twofaSetup.qrCodeDataUrl;
      qrImage.alt = '2FA QR code';
      secretText.textContent = data.twofaSetup.secret;
      twofaSection.hidden = false;
      twofaSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  } catch (error) {
    showAlert(alertBox, 'error', error.message);
  } finally {
    restoreButton();
  }
}

async function submitLogin(event) {
  event.preventDefault();

  const form = event.currentTarget;
  const alertBox = document.getElementById('loginAlert');
  const submitButton = form.querySelector('button[type="submit"]');
  const restoreButton = setLoadingState(submitButton, 'Verifying credentials...');
  const otpInput = form.querySelector('input[name="otp"]');

  clearAlert(alertBox);

  const formData = new FormData(form);
  const payload = {
    identifier: formData.get('identifier'),
    password: formData.get('password'),
    otp: formData.get('otp')
  };

  try {
    const response = await fetch('/auth/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(payload)
    });

    const data = await readJson(response);
    showAlert(alertBox, 'success', data.message || 'Login successful.');

    if (data.redirectTo) {
      window.location.href = data.redirectTo;
    }
  } catch (error) {
    showAlert(alertBox, 'error', error.message);

    if (error.payload && error.payload.twofaRequired && otpInput) {
      otpInput.focus();
    }
  } finally {
    restoreButton();
  }
}

function formatDateTime(value) {
  if (!value) {
    return 'Unknown';
  }

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString();
}

async function loadDashboard() {
  try {
    const response = await fetch('/api/me', {
      headers: {
        Accept: 'application/json'
      }
    });

    const data = await readJson(response);

    const welcomeMessage = document.getElementById('welcomeMessage');
    const dashboardIntro = document.getElementById('dashboardIntro');
    const sessionId = document.getElementById('sessionId');
    const sessionExpires = document.getElementById('sessionExpires');
    const authenticatedAt = document.getElementById('authenticatedAt');
    const accountUsername = document.getElementById('accountUsername');
    const accountEmail = document.getElementById('accountEmail');
    const twofaStatus = document.getElementById('twofaStatus');

    if (welcomeMessage) {
      welcomeMessage.textContent = `Welcome, ${data.user.username}`;
    }

    if (dashboardIntro) {
      dashboardIntro.textContent = 'Your private dashboard is protected by a server-side session.';
    }

    if (sessionId) {
      sessionId.textContent = data.session.id;
    }

    if (sessionExpires) {
      sessionExpires.textContent = formatDateTime(data.session.expires);
    }

    if (authenticatedAt) {
      authenticatedAt.textContent = formatDateTime(data.session.authenticatedAt);
    }

    if (accountUsername) {
      accountUsername.textContent = data.user.username;
    }

    if (accountEmail) {
      accountEmail.textContent = data.user.email;
    }

    if (twofaStatus) {
      twofaStatus.textContent = data.user.twofaEnabled ? 'Enabled' : 'Not enabled';
    }
  } catch (error) {
    window.location.href = '/login';
  }
}

async function logout() {
  const button = document.getElementById('logoutButton');
  const restoreButton = setLoadingState(button, 'Logging out...');

  try {
    const response = await fetch('/auth/logout', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      }
    });

    await readJson(response);
    window.location.href = '/login';
  } catch (error) {
    window.location.href = '/login';
  } finally {
    restoreButton();
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const page = document.body.dataset.page;

  if (page === 'register') {
    const registerForm = document.getElementById('registerForm');
    if (registerForm) {
      registerForm.addEventListener('submit', submitRegistration);
    }
  }

  if (page === 'login') {
    const loginForm = document.getElementById('loginForm');
    if (loginForm) {
      loginForm.addEventListener('submit', submitLogin);
    }
  }

  if (page === 'dashboard') {
    loadDashboard();

    const logoutButton = document.getElementById('logoutButton');
    if (logoutButton) {
      logoutButton.addEventListener('click', logout);
    }
  }
});
