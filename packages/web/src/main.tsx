import { createRoot } from 'react-dom/client';
import './index.css';
import { App } from './App.tsx';
import { Consent, SignIn } from './auth.tsx';

// /login and /consent are where the OAuth server sends people during an MCP client's sign-in.
const path = location.pathname.replace(/\/$/, '');
createRoot(document.getElementById('root')!).render(
  path === '/login' ? <SignIn oauth={location.search.slice(1)} /> : path === '/consent' ? <Consent /> : <App />,
);
