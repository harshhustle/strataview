export async function charge(sku: string, qty: number) {
  await fetch('http://billing/api/charges', { method: 'POST', body: JSON.stringify({ sku, qty }) });
}
