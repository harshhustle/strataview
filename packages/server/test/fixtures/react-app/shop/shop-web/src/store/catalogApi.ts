import { createApi, fetchBaseQuery } from '@reduxjs/toolkit/query/react';

export const catalogApi = createApi({
  reducerPath: 'catalog',
  baseQuery: fetchBaseQuery({ baseUrl: '/api' }),
  endpoints: (b) => ({
    getProduct: b.query<unknown, string>({ query: (id) => `/products/${id}` }),
    addReview: b.mutation<void, { id: string; stars: number }>({
      query: ({ id, stars }) => ({ url: `/products/${id}/reviews`, method: 'POST', body: { stars } }),
    }),
  }),
});
