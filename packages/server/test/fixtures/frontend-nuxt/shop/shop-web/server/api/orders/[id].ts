export default defineEventHandler(async (event) => {
  const session = getCookie(event, 'session');
  if (!session) throw createError({ statusCode: 401 });
  const { ordersUrl } = useRuntimeConfig();
  return $fetch(`${ordersUrl}/${getRouterParam(event, 'id')}`);
});
