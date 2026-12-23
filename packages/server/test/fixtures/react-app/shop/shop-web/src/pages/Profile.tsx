import { useEffect, useState } from 'react';
import useSWR from 'swr';
import { request, api } from '@/api/request';

const fetcher = (url: string) => fetch(url).then((r) => r.json());

export function Profile({ orderId }: { orderId: string }) {
  const [me, setMe] = useState<unknown>(null);
  const { data: products } = useSWR('/api/products', fetcher);

  useEffect(() => {
    request('/users/me').then(setMe);
  }, []);

  const login = async (email: string, password: string) => {
    await fetch('/api/login', { method: 'POST', body: JSON.stringify({ email, password }) });
  };
  const cancel = () => api.del(`/orders/${orderId}`);
  const pay = (card: string) => fetch('https://api.stripe.com/v1/tokens', { method: 'POST', body: card });
  const track = (page: string) => fetch(`/internal/metrics?page=${page}`);

  return (
    <div onClick={cancel}>
      {String(me)} {String(products)} {String(login)} {String(pay)} {String(track)}
    </div>
  );
}
