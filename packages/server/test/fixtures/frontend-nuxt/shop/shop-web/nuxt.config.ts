export default defineNuxtConfig({
  modules: ['@pinia/nuxt'],
  runtimeConfig: {
    ordersUrl: process.env.ORDERS_URL || 'http://localhost:4000/v1/orders',
    public: { apiBase: 'http://localhost:4000/v1' },
  },
});
