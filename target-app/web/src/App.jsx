import { useState } from 'react';
import { Routes, Route, Link, Navigate } from 'react-router-dom';
import { Ctx, decode } from './lib';
import { Login, Products, Cart, Orders, Admin } from './pages';

export default function App() {
  const [version, setV] = useState(localStorage.v || 'v1');
  const [token, setT] = useState(localStorage.t || '');
  const setVersion = (v) => { localStorage.v = v; setV(v); };
  const setToken = (t) => { localStorage.t = t; setT(t); };
  const user = decode(token);
  const guard = (el) => (token ? el : <Navigate to="/login" />);

  return (
    <Ctx.Provider value={{ version, token, setToken, user }}>
      <nav>
        <b>ShopLab</b>
        <Link to="/products">Products</Link>
        <Link to="/cart">Cart</Link>
        <Link to="/orders">Orders</Link>
        <Link to="/admin">Admin</Link>
        <span className="sp" />
        API
        <select value={version} onChange={(e) => setVersion(e.target.value)}>
          <option value="v1">v1 (weak)</option>
          <option value="v2">v2 (hardened)</option>
        </select>
        {token ? (
          <>
            <span>{user.email || 'user'} ({user.role || '?'})</span>
            <button onClick={() => setToken('')}>Log out</button>
          </>
        ) : (
          <Link to="/login">Log in</Link>
        )}
      </nav>
      <main>
        <Routes>
          <Route path="/" element={<Navigate to="/products" />} />
          <Route path="/login" element={<Login />} />
          <Route path="/products" element={<Products />} />
          <Route path="/cart" element={guard(<Cart />)} />
          <Route path="/orders" element={guard(<Orders />)} />
          <Route path="/admin" element={guard(<Admin />)} />
        </Routes>
      </main>
    </Ctx.Provider>
  );
}
