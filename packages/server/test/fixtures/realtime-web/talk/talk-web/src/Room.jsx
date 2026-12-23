import { useEffect, useRef, useState } from 'react';
import { socket } from './socket';

export function Room() {
  const [lines, setLines] = useState([]);
  const prices = useRef(null);
  useEffect(() => {
    socket.on('said', (m) => setLines((l) => [...l, m.text]));
    const feed = new EventSource('/api/feed');
    prices.current = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/prices`);
    prices.current.onmessage = (e) => console.log(e.data);
    return () => feed.close();
  }, []);
  const watch = (symbol) => prices.current.send(JSON.stringify({ symbol }));
  return (
    <>
      {lines.map((l) => <p key={l}>{l}</p>)}
      <button onClick={() => socket.emit('say', { text: 'hi' })}>Say</button>
      <button onClick={() => watch('ACME')}>Watch</button>
      <button onClick={() => new WebSocket('ws://talk-api:4000/prices')}>Plain</button>
      <button onClick={() => new WebSocket('wss://stream.example.com/ticks')}>Third party</button>
    </>
  );
}
