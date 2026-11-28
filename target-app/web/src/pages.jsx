import { useState, useContext, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Ctx, call } from './lib';

const Json = ({ r }) => r ? <pre className={r.status >= 400 ? 'bad' : 'ok'}>HTTP {r.status}{'\n'}{JSON.stringify(r.data, null, 2)}</pre> : null;

const DEMO = [
  ['alice@shop.test', 'password123'],
  ['bob@shop.test', 'letmein'],
  ['admin@shop.test', 'admin123'],
];

export function Login() {
  const { version, setToken } = useContext(Ctx);
  const nav = useNavigate();
  const [email, setEmail] = useState(''), [password, setPassword] = useState(''), [msg, setMsg] = useState('');

  const login = async (e, p) => {
    const r = await call(version, '', '/login', { method: 'POST', body: JSON.stringify({ email: e, password: p }) });
    if (r.data?.token) { setToken(r.data.token); nav('/products'); }
    else setMsg(`Login failed (HTTP ${r.status}): ${r.data?.error || 'unknown error'}`);
  };

  return (
    <div className="card">
      <h2>Log in</h2>
      <input placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} />
      <input placeholder="Password" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
      <button onClick={() => login(email, password)}>Log in</button>
      <h3>Demo users</h3>
      {DEMO.map(([e, p]) => <button key={e} onClick={() => login(e, p)}>{e}</button>)}
      <p className="bad">{msg}</p>
      <small>
        v1 is intentionally weak. Try email <code>' OR '1'='1' -- </code> with any password.
      </small>
    </div>
  );
}

export function Products() {
  const { version, token } = useContext(Ctx);
  const [q, setQ] = useState(''), [r, setR] = useState(), [msg, setMsg] = useState('');
  const search = async () => setR(await call(version, '', '/products?q=' + encodeURIComponent(q)));
  useEffect(() => { search(); }, [version]); // eslint-disable-line

  const addToCart = async (productId) => {
    if (!token) return setMsg('Log in first to add items to your cart.');
    const res = await call(version, token, '/cart', { method: 'POST', body: JSON.stringify({ productId, quantity: 1 }) });
    setMsg(res.status < 300 ? 'Added to cart.' : `Could not add item (HTTP ${res.status}).`);
  };

  return (
    <div className="card">
      <h2>Products</h2>
      <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search products" />
      <button onClick={search}>Search</button>
      <p>{msg}</p>
      <div className="grid">
        {Array.isArray(r?.data) && r.data.map((p) => (
          <div className="product" key={p.id}>
            <b>{p.name}</b><br />
            <small>{p.description}</small><br />
            ${Number(p.price).toFixed(2)}
            <button onClick={() => addToCart(p.id)}>Add to cart</button>
          </div>
        ))}
      </div>
    </div>
  );
}

export function Cart() {
  const { version, token } = useContext(Ctx);
  const [r, setR] = useState();
  const load = async () => setR(await call(version, token, '/cart'));
  useEffect(() => { load(); }, [version]); // eslint-disable-line
  const remove = async (id) => { await call(version, token, '/cart/' + id, { method: 'DELETE' }); load(); };
  const checkout = async () => { const res = await call(version, token, '/checkout', { method: 'POST' }); setR(res); load(); };

  return (
    <div className="card">
      <h2>Cart</h2>
      {Array.isArray(r?.data) && r.data.map((i) => (
        <div key={i.id} className="row-item">
          {i.name} × {i.quantity} — ${Number(i.price).toFixed(2)}
          <button onClick={() => remove(i.id)}>Remove</button>
        </div>
      ))}
      <button onClick={checkout}>Checkout</button>
      <Json r={r} />
    </div>
  );
}

export function Orders() {
  const { version, token } = useContext(Ctx);
  const [id, setId] = useState('1'), [r, setR] = useState();
  return (
    <div className="card">
      <h2>Orders</h2>
      <button onClick={async () => setR(await call(version, token, '/orders'))}>My orders (v1 shows everyone's)</button>
      <input value={id} onChange={(e) => setId(e.target.value)} style={{ width: 60 }} />
      <button onClick={async () => setR(await call(version, token, '/orders/' + id))}>Get order by ID</button>
      <Json r={r} />
    </div>
  );
}

export function Admin() {
  const { version, token } = useContext(Ctx);
  const [r, setR] = useState();
  return (
    <div className="card">
      <h2>Admin: users</h2>
      <p>This page is reachable by anyone on purpose — the API decides who actually gets data.</p>
      <button onClick={async () => setR(await call(version, token, '/admin/users'))}>Load users</button>
      <Json r={r} />
    </div>
  );
}
