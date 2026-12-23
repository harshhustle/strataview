import { http } from './http';

export const listOrders = () => http.get('/orders');
export const getOrder = (id: string) => http.get(`/orders/${id}`);
export const createOrder = (sku: string, qty: number) => http.post('/orders', { sku, qty });
