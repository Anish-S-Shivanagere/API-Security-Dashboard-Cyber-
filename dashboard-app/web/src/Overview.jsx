import { useEffect, useState } from 'react';
import { get, post } from './lib';

const COLOR = { critical: '#b91c1c', high: '#c2410c', medium: '#a16207' };
const time = (ts) => new Date(ts).toLocaleTimeString();

export default function Overview() {
  const [stats, setStats] = useState({});
  const [alerts, setAlerts] = useState([]);
  const [events, setEvents] = useState([]);
  const [scores, setScores] = useState({});
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  const load = async () => {
    try {
      setStats(await get('/stats'));
      setAlerts(await get('/alerts'));
      setEvents(await get('/events'));
      setScores(await get('/scores'));
      setErr('');
    } catch (e) { setErr('Monitor API unreachable on :5001'); }
  };
  useEffect(() => { load(); const i = setInterval(load, 3000); return () => clearInterval(i); }, []);

  const scan = async () => { setBusy(true); try { setScores(await post('/scan', {})); } catch (e) { setErr('Scan failed'); } setBusy(false); load(); };

  return (
    <div>
      <p className="bad">{err}</p>
      <div className="row">
        {['v1', 'v2'].map((v) => {
          const s = scores[v], st = stats[v];
          return (
            <div className="card" key={v}>
              <h3>API {v} {s && <span className="grade">{s.grade} ({s.score}/100)</span>}</h3>
              <small>{st ? `${st.total} requests, ${st.errors} errors, ${st.alerts} alerts` : 'No traffic yet'}</small>
              {s?.results.map((t) => (
                <div key={t.name} className={t.pass ? 'ok' : 'bad'}>
                  {t.pass ? 'Pass' : 'Fail'}: {t.name} <small>({t.note})</small>
                </div>
              ))}
            </div>
          );
        })}
      </div>

      <div className="card">
        <button onClick={scan} disabled={busy}>{busy ? 'Scanning...' : 'Run security scan'}</button>
        <small> Runs real HTTP requests against the target's v1 and v2 APIs and scores each out of 100.</small>
      </div>

      <div className="card">
        <h3>Alerts ({alerts.length})</h3>
        <table>
          <thead><tr><th>Time</th><th>Severity</th><th>Threat</th><th>API</th><th>Who</th><th>Detail</th></tr></thead>
          <tbody>
            {alerts.slice(0, 25).map((a) => (
              <tr key={a.id}>
                <td>{time(a.ts)}</td>
                <td style={{ color: COLOR[a.severity], fontWeight: 600 }}>{a.severity}</td>
                <td>{a.rule}</td><td>{a.version}</td><td>{a.app_user || a.ip}</td><td>{a.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h3>Recent requests</h3>
        <table>
          <thead><tr><th>Time</th><th>API</th><th>Request</th><th>Status</th><th>User</th></tr></thead>
          <tbody>
            {events.slice(0, 15).map((e) => (
              <tr key={e.id}>
                <td>{time(e.ts)}</td><td>{e.version}</td>
                <td>{e.method} {e.path}{e.query ? '?' + e.query : ''}</td>
                <td className={e.status >= 400 ? 'bad' : 'ok'}>{e.status}</td>
                <td>{e.app_user || '-'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
