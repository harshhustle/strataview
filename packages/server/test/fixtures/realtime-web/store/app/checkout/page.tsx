import { BuyButton } from './buy-button';

export default async function Page() {
  const stock = await fetch('http://inventory/api/stock').then((r) => r.json());
  return <BuyButton stock={stock} />;
}
