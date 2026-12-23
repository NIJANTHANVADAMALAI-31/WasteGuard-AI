const API = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000/api/v1';
let accessToken = null;
let csrfToken = null;
let activeRole = localStorage.getItem('wg_active_role') || null;
export const session = {
    set(data) { accessToken = data.access_token; csrfToken = data.csrf_token; activeRole = data.user?.active_role || activeRole || data.user?.roles?.[0] || null; if (activeRole)
        localStorage.setItem('wg_active_role', activeRole); this.user = data.user; },
    clear() { accessToken = null; csrfToken = null; activeRole = null; localStorage.removeItem('wg_active_role'); this.user = null; },
    get user() { return this._user; }, set user(v) { this._user = v; },
    get role() { return activeRole; },
};
async function request(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (accessToken)
        headers.set('Authorization', `Bearer ${accessToken}`);
    if (options.body && !(options.body instanceof FormData))
        headers.set('Content-Type', 'application/json');
    if (path.includes('/auth/refresh') || path.includes('/auth/logout'))
        if (csrfToken)
            headers.set('X-CSRF-Token', csrfToken);
    if (path.includes('/auth/refresh') && activeRole)
        headers.set('X-Active-Role', activeRole);
    let response = await fetch(`${API}${path}`, { ...options, headers, credentials: 'include' });
    if (response.status === 401 && accessToken && !path.includes('/auth/')) {
        const renewed = await fetch(`${API}/auth/refresh`, { method: 'POST', credentials: 'include', headers: { 'X-CSRF-Token': csrfToken || '', 'X-Active-Role': activeRole || '' } });
        if (renewed.ok) {
            session.set(await renewed.json());
            headers.set('Authorization', `Bearer ${accessToken}`);
            response = await fetch(`${API}${path}`, { ...options, headers, credentials: 'include' });
        }
        else
            session.clear();
    }
    const body = await response.json().catch(() => ({}));
    if (!response.ok)
        throw new Error(body.detail || body.error?.message || `Request failed (${response.status})`);
    return body;
}
export const api = {
    get: p => request(p), post: (p, body) => request(p, { method: 'POST', body: body instanceof FormData ? body : JSON.stringify(body) }),
    patch: (p, body) => request(p, { method: 'PATCH', body: JSON.stringify(body) }),
    restore: async () => { try {
        const c = await fetch(`${API}/auth/csrf`, { credentials: 'include' }).then(r => r.json());
        csrfToken = c.csrf_token;
        if (!activeRole)
            return null;
        const data = await request('/auth/refresh', { method: 'POST' });
        session.set(data);
        return data.user;
    }
    catch {
        session.clear();
        return null;
    } },
    login: async (credentials) => { const data = await request('/auth/login', { method: 'POST', body: JSON.stringify(credentials) }); session.set(data); return data; },
    download: async (path) => { const response = await fetch(`${API}${path}`, { credentials: 'include', headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {} }); if (!response.ok)
        throw new Error(`Download failed (${response.status})`); const blob = await response.blob(); const url = URL.createObjectURL(blob); const a = document.createElement('a'); a.href = url; a.download = path.split('/').pop() || 'wasteguard-file'; a.click(); URL.revokeObjectURL(url); },
    logout: async () => { try {
        await request('/auth/logout', { method: 'POST' });
    }
    finally {
        session.clear();
    } },
};
