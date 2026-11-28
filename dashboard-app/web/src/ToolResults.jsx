import { useEffect, useState } from 'react';
import { get, post } from './lib';

const COLOR = { critical: '#b91c1c', high: '#c2410c', medium: '#a16207', low: '#15803d' };
const time = (ts) => new Date(ts).toLocaleTimeString();

export default function ToolResults() {
  const [reports, setReports] = useState([]);
  const [msg, setMsg] = useState('');

  const load = () => get('/reports').then(setReports).catch(() => setMsg('Monitor API unreachable on :5001'));
  useEffect(() => { load(); }, []);

  // --- Burp Suite: logged by hand, since Community edition has no automated report export ---
  const [burp, setBurp] = useState({ severity: 'high', title: '', endpoint: '', evidence: '' });
  const logBurp = async () => {
    if (!burp.title) return setMsg('Give the finding a title first.');
    await post('/import/manual', { tool: 'burp', ...burp });
    setBurp({ severity: 'high', title: '', endpoint: '', evidence: '' });
    setMsg('Logged.'); load();
  };

  // --- Hydra: paste its console output or -o output file ---
  const [hydraText, setHydraText] = useState('');
  const importHydra = async () => {
    const r = await post('/import/hydra', hydraText, true);
    setMsg(`Imported ${r.imported} cracked credential(s) from Hydra.`);
    setHydraText(''); load();
  };

  // --- OWASP ZAP: paste its JSON report ---
  const [zapText, setZapText] = useState('');
  const importZap = async () => {
    try {
      const r = await post('/import/zap', zapText, true);
      setMsg(`Imported ${r.imported} finding(s) from ZAP.`);
      setZapText(''); load();
    } catch (e) { setMsg('Could not parse that JSON.'); }
  };

  return (
    <div>
      <p>{msg}</p>

      <div className="row">
        <div className="card">
          <h3>Log a Burp Suite finding</h3>
          <p><small>Burp Community has Proxy, Repeater and Intruder but no automated report export.
            Point Burp's proxy at the target API, craft a payload in Repeater, and log what you found here.</small></p>
          <select value={burp.severity} onChange={(e) => setBurp({ ...burp, severity: e.target.value })}>
            <option value="critical">critical</option><option value="high">high</option>
            <option value="medium">medium</option><option value="low">low</option>
          </select>
          <input placeholder="Title, e.g. Auth bypass via injected email" value={burp.title}
            onChange={(e) => setBurp({ ...burp, title: e.target.value })} />
          <input placeholder="Endpoint, e.g. /v1/login" value={burp.endpoint}
            onChange={(e) => setBurp({ ...burp, endpoint: e.target.value })} />
          <textarea placeholder="Evidence: the request/response that worked" value={burp.evidence}
            onChange={(e) => setBurp({ ...burp, evidence: e.target.value })} />
          <button onClick={logBurp}>Log finding</button>
        </div>

        <div className="card">
          <h3>Import Hydra results</h3>
          <p><small>Run Hydra with <code>-o hydra-out.txt</code>, then paste the file's contents (or the console
            output) below. Lines with <code>host: ... login: ... password: ...</code> are parsed automatically.</small></p>
          <textarea placeholder="Paste Hydra output here" value={hydraText} onChange={(e) => setHydraText(e.target.value)} />
          <button onClick={importHydra}>Import</button>
        </div>

        <div className="card">
          <h3>Import OWASP ZAP report</h3>
          <p><small>In ZAP: Report → Generate Report → JSON. Paste the file's contents below.</small></p>
          <textarea placeholder="Paste ZAP JSON report here" value={zapText} onChange={(e) => setZapText(e.target.value)} />
          <button onClick={importZap}>Import</button>
        </div>
      </div>

      <div className="card">
        <h3>All tool findings ({reports.length})</h3>
        <table>
          <thead><tr><th>Time</th><th>Tool</th><th>Severity</th><th>Title</th><th>Endpoint</th><th>Evidence</th></tr></thead>
          <tbody>
            {reports.map((r) => (
              <tr key={r.id}>
                <td>{time(r.ts)}</td><td>{r.tool}</td>
                <td style={{ color: COLOR[r.severity] || '#333', fontWeight: 600 }}>{r.severity}</td>
                <td>{r.title}</td><td>{r.endpoint}</td><td>{r.evidence}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
