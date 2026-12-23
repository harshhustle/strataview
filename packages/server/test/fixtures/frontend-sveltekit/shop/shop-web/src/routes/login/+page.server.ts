export const actions = {
  default: async ({ request, cookies }) => {
    const form = await request.formData();
    cookies.set('session', String(form.get('email')), { path: '/' });
  },
};
