import { Routes, Route, Link } from 'react-router-dom';
import Overview from './Overview';
import ToolResults from './ToolResults';

export default function App() {
  return (
    <>
      <nav>
        <b>ShopLab Monitor</b>
        <Link to="/">Overview</Link>
        <Link to="/tools">Tool results</Link>
      </nav>
      <main>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/tools" element={<ToolResults />} />
        </Routes>
      </main>
    </>
  );
}
