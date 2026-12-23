'use client';

export function BuyButton({ stock }) {
  const buy = () => fetch('/api/orders', { method: 'POST', body: JSON.stringify({ sku: stock.sku, qty: 1 }) });
  return <button onClick={buy}>Buy</button>;
}
