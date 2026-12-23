export default defineNuxtPlugin(() => {
  const { public: { apiBase } } = useRuntimeConfig();
  const backend = $fetch.create({ baseURL: apiBase, headers: { Authorization: 'Bearer x' } });
  return { provide: { backend } };
});
