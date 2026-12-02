window.API = (function () {
  let csrfToken = '';
  let onUnauthorized = null;

  function setCSRF(token) {
    csrfToken = token || '';
  }

  function setUnauthorizedHandler(fn) {
    onUnauthorized = fn;
  }

  async function request(method, path, body) {
    const headers = { Accept: 'application/json' };
    const opts = { method, headers, credentials: 'same-origin' };
    if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const text = await resp.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { raw: text };
    }
    if (resp.status === 401) {
      if (onUnauthorized && path !== '/api/auth/login') {
        onUnauthorized();
      }
      throw new Error(data.error || 'Unauthorized');
    }
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  return {
    setCSRF,
    setUnauthorizedHandler,
    get: (p) => request('GET', p),
    post: (p, b) => request('POST', p, b),
    put: (p, b) => request('PUT', p, b),
    del: (p) => request('DELETE', p)
  };
})();
