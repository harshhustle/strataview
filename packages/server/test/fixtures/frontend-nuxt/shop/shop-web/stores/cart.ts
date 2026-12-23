import { defineStore } from 'pinia';

export const useCartStore = defineStore('cart', {
  state: () => ({ items: [] as string[] }),
  actions: {
    async load() {
      const { get } = useApi();
      this.items = await get('/cart');
    },
    async add(sku: string, qty: number) {
      await useApi().post('/cart', { sku, qty });
    },
  },
});
