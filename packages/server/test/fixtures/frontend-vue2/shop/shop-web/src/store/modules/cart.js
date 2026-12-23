import http from '../../plugins/axios';

const state = { items: [] };
const actions = {
  async load({ commit }) {
    const { data } = await http.get('/cart');
    commit('set', data);
  },
  add({ dispatch }, { sku, qty }) {
    return http.post('/cart/items', { sku, qty }).then(() => dispatch('load'));
  },
  remove(ctx, sku) {
    return http.delete(`/cart/items/${sku}`);
  },
};
export default { namespaced: true, state, actions };
