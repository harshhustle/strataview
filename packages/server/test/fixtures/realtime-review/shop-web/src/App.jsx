import React from 'react';
export default function App({ id }) {
  const act = () => {
    fetch(`/api/users/${id}/reset-password`, { method: 'PUT', body: '{}' });
    fetch('/api/devices/register', { method: 'POST', body: '{}' });
    fetch('/api/auth/register', { method: 'POST', body: '{}' });
    fetch('/api/register', { method: 'POST', body: '{}' });
    fetch('/api/login', { method: 'POST', body: '{}' });
    fetch('/api/reset-password', { method: 'POST', body: '{}' });
  };
  return <button onClick={act}>go</button>;
}
