import React from 'react';
import { createRoot } from 'react-dom/client';

function App() {
  React.useEffect(() => { fetch('/api/notes').then((r) => r.json()); }, []);
  return <main />;
}
createRoot(document.getElementById('root')).render(<App />);
