export const M = import.meta.env.VITE_MONITOR_URL || 'http://localhost:5001';
export const get = (path) => fetch(M + path).then((r) => r.json());
export const post = (path, body, isText) => fetch(M + path, {
  method: 'POST',
  headers: { 'content-type': isText ? 'text/plain' : 'application/json' },
  body: isText ? body : JSON.stringify(body),
}).then((r) => r.json());
