import { createContext } from 'react';

export const API = import.meta.env.VITE_TARGET_URL || 'http://localhost:4000';
export const Ctx = createContext();

export async function call(version, token, path, opts = {}) {
  const r = await fetch(`${API}/${version}${path}`, {
    ...opts,
    headers: { 'content-type': 'application/json', ...(token && { authorization: 'Bearer ' + token }) },
  });
  let data = null;
  try { data = await r.json(); } catch (e) {}
  return { status: r.status, data };
}

export const decode = (t) => {
  try { return JSON.parse(atob(t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); }
  catch (e) { return {}; }
};
