export const useApi = () => {
  const config = useRuntimeConfig();
  const get = <T>(path: string) => $fetch<T>(path, { baseURL: config.public.apiBase });
  const post = <T>(path: string, body: Record<string, unknown>) =>
    $fetch<T>(path, { baseURL: config.public.apiBase, method: 'POST', body, credentials: 'include' });
  return { get, post };
};
