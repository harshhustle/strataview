import React, { useEffect } from 'react';
export default function App() {
  useEffect(() => {
    const ops = new WebSocket('ws://two:8082/');
    return () => ops.close();
  }, []);
  return <main />;
}
