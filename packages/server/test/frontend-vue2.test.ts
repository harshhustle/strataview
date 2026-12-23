/**
 * Vue 2 (fixtures/frontend-vue2): single-file components, an axios plugin on Vue.prototype, a Vuex store and an
 * api/ folder over a request instance, next to the Express API they call.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { org } from './org.ts';
import { withTree } from './scan-tree.ts';
const { scan } = await import('../../cli/src/scan.ts');

const { m, bundles } = await org('frontend-vue2');
const calls: any[] = bundles[0].outbound_calls.filter((c: any) => c.service === 'shop-web');
const short = (k: string) => k.replace(/^shop-web\/src\/|@shop-web/g, '');
const at = (where: string) => calls.find((c) => short(c.key) === where) ?? assert.fail(`no call at ${where}`);

test('a Vue app is a Frontend service, whatever its Storybook depends on', () => {
  assert.deepEqual(bundles[0].services.map((s: any) => [s.name, s.framework, s.runtime.platform, s.detected_by]), [['shop-api', 'express', null, 'package.json depends on express'], ['shop-web', 'Vue', 'Browser', 'package.json depends on vue']]);
});

test('calls in components, the store and the api folder, cited on the lines of the .vue file', () => {
  const web = '${env:VUE_APP_API_URL:http://localhost:3000/api}';
  assert.deepEqual(Object.fromEntries(calls.map((c) => [short(c.key), `${c.method} ${c.url_template}`])), {
    'api/user.js:4': 'POST /api/user/login',
    'api/user.js:8': 'GET /api/user/info',
    'store/modules/cart.js:6': `GET ${web}/cart`,
    'store/modules/cart.js:10': `POST ${web}/cart/items`,
    'store/modules/cart.js:13': `DELETE ${web}/cart/items/{sku}`,
    'components/ProductList.vue:16': `GET ${web}/products`,
    'components/ProductList.vue:18': 'GET /api/banners',
    'components/ProductList.vue:22': `GET ${web}/products/{id}`,
    'components/ProductList.vue:31': 'PUT /api/user/address',
  });
  assert.equal(at('components/ProductList.vue:16').citations[0].snippet, "this.$http.get('/products')");
  assert.deepEqual(at('components/ProductList.vue:31').request_fields.map((f: any) => f.name), ['street']);
  assert.equal(at('components/ProductList.vue:16').auth.identity_propagation, 'forwarded_user_token', 'the plugin sets Authorization');
  assert.equal(at('api/user.js:4').auth.identity_propagation, 'Unknown');
});

test('the calls link to the API', () => {
  assert.deepEqual(Object.fromEntries(m.edges.filter((e) => e.from_service === 'shop-web').map((e) => [short(e.call_key), e.to_endpoint ?? e.status])), {
    'api/user.js:4': 'shop-api|POST|/api/user/login',
    'api/user.js:8': 'shop-api|GET|/api/user/info',
    'store/modules/cart.js:6': 'shop-api|GET|/api/cart',
    'store/modules/cart.js:10': 'shop-api|POST|/api/cart/items',
    'store/modules/cart.js:13': 'shop-api|DELETE|/api/cart/items/{sku}',
    'components/ProductList.vue:16': 'shop-api|GET|/api/products',
    'components/ProductList.vue:18': 'shop-api|GET|/api/banners',
    'components/ProductList.vue:22': 'shop-api|GET|/api/products/{id}',
    'components/ProductList.vue:31': 'shop-api|PUT|/api/user/address',
  });
});

test('Vue 3: script setup, provide / inject, globalProperties, composables, Pinia, vite aliases; a component library is no app', async () => {
  await withTree({
    'web/package.json': { name: 'web', dependencies: { vue: '3', pinia: '2', axios: '1' }, devDependencies: { vite: '5' } },
    'web/index.html': '<div id="app"></div><script type="module" src="/src/main.ts"></script>',
    'web/vite.config.ts': "import path from 'node:path';\nexport default { resolve: { alias: { '#api': path.resolve(__dirname, './src/services') } } };\n",
    'web/src/main.ts': "import { createApp } from 'vue';\nimport App from './App.vue';\nimport { Api } from '#api/client';\nconst api = new Api(import.meta.env.VITE_API ?? 'http://localhost:8000');\nconst app = createApp(App);\napp.provide('api', api);\napp.config.globalProperties.$api = api;\napp.mount('#app');\n",
    'web/src/services/client.ts': "export class Api {\n  constructor(private base: string) {}\n  get<T>(path: string): Promise<T> { return this.send('GET', path) }\n  post<T>(path: string, body: object): Promise<T> { return this.send('POST', path, body) }\n  private async send(method: string, path: string, body?: object) {\n    const r = await fetch(this.base + path, { method, body: JSON.stringify(body), credentials: 'include' });\n    return r.json();\n  }\n}\n",
    'web/src/App.vue': "<script setup lang=\"ts\">\nimport { inject, computed } from 'vue';\nimport type { Api } from '#api/client';\nimport { useCrud } from './useCrud';\nimport { useCart } from './stores/cart';\nconst api = inject('api') as Api;\nconst users = useCrud('users');\nconst cart = useCart();\nawait api.get('/me');\nawait api.post('/me/avatar', { url: 'x' });\nawait users.one('7');\nawait cart.fetchPart('/totals');\n</script>\n\n<template><p>hi</p></template>\n",
    'web/src/Old.vue': '<template><p/></template>\n<script lang="ts">\nexport default {\n  methods: {\n    go() { return this.$api.get(`/old/${this.id}`) },\n  },\n}\n</script>\n',
    'web/src/useCrud.ts': "import axios from 'axios';\nexport function useCrud(name: string) {\n  const list = () => axios.get(`/api/${name}`);\n  const one = (id: string) => axios.get('/api/' + name + '/' + id);\n  return { list, one };\n}\n",
    'web/src/stores/cart.ts': "import { defineStore } from 'pinia';\nexport const useCart = defineStore('cart', {\n  state: () => ({ root: '/api/cart' }),\n  actions: {\n    async load() { return fetch(this.root) },\n    async fetchPart(path: string) { return fetch(this.root + path) },\n  },\n});\n",
    'kit/package.json': { name: 'kit', peerDependencies: { vue: '3' }, devDependencies: { vue: '3', vite: '5' } },
    'kit/src/Button.vue': '<script setup>\ndefineProps({ a: String })\n</script>\n',
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.services.map((s: any) => s.name), ['web']);
    const base = '${env:VITE_API:http://localhost:8000}';
    assert.deepEqual(bundle.outbound_calls.map((c: any) => `${c.key.replace(/^web\/src\/|@web/g, '')} ${c.method} ${c.url_template}`).sort(), [
      `App.vue:10 POST ${base}/me/avatar`,
      'App.vue:12 GET /api/cart/totals',
      `App.vue:9 GET ${base}/me`,
      'useCrud.ts:3 GET /api/{name}',
      `Old.vue:5 GET ${base}/old/{id}`,
      'useCrud.ts:4 GET /api/{name}/{id}',
      'stores/cart.ts:5 GET /api/cart',
    ].sort());
    assert.ok(bundle.outbound_calls.filter((c: any) => c.url_template.startsWith(base)).every((c: any) => c.auth.identity_propagation === 'forwarded_user_token'));
  });
});

test('vue-axios installs this.axios, this.$http and Vue.axios', async () => {
  await withTree({
    'package.json': { name: 'v', dependencies: { vue: '2', axios: '1', 'vue-axios': '3' } }, 'public/index.html': '<div id="app"></div>',
    'src/main.js': "import Vue from 'vue';\nimport axios from 'axios';\nimport VueAxios from 'vue-axios';\naxios.defaults.baseURL = process.env.VUE_APP_API;\nVue.use(VueAxios, axios);\nnew Vue({}).$mount('#app');\n",
    'src/A.vue': "<script>\nimport Vue from 'vue';\nexport default {\n  methods: {\n    a() { this.axios.get('/a'); },\n    b() { this.$http.post('/b', {}); },\n    c() { Vue.axios.get('/c'); },\n  },\n};\n</script>\n",
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.outbound_calls.map((c: any) => `${c.method} ${c.url_template}`), ['GET ${env:VUE_APP_API}/a', 'POST ${env:VUE_APP_API}/b', 'GET ${env:VUE_APP_API}/c']);
  });
});

test('HTML comments: around a script they remove it, inside one they are text', async () => {
  await withTree({
    'package.json': { name: 'v', dependencies: { vue: '3' } }, 'index.html': '<script type="module" src="/src/App.vue"></script>',
    'src/App.vue': "<!-- <script>\nfetch('/old');\n</script> -->\n<script setup>\nconst s = '<!-- ';\nfetch('/a');\nconst e = ' -->';\nfetch('/b');\n</script>\n",
  }, async (root) => {
    const { bundle } = await scan(root, 'r');
    assert.deepEqual(bundle.outbound_calls.map((c: any) => c.key), ['src/App.vue:6@v', 'src/App.vue:8@v']);
  });
});
