import { PUBLIC_API_URL } from '$env/static/public';

export class CatalogApi {
  #cache = new Map<string, unknown>();
  constructor(private request: typeof fetch = fetch) {}

  products() {
    return fetch(`${PUBLIC_API_URL}/catalog/products`);
  }
}

export const post = (path: string, body: unknown) => fetch(path, { method: 'POST', body: JSON.stringify(body) });
