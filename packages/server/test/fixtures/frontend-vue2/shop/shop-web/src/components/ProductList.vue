<template>
  <ul>
    <li v-for="p in products" :key="p.id" @click="open(p.id)">{{ p.name }}</li>
  </ul>
</template>

<script>
import axios from 'axios';
import { login } from '../api/user';

export default {
  data() {
    return { products: [], base: '/api/banners' };
  },
  async created() {
    const { data } = await this.$http.get('/products');
    this.products = data;
    await axios.get(this.base);
  },
  methods: {
    async open(id) {
      await this.$http.get(`/products/${id}`);
    },
    signIn(email, password) {
      return login({ email, password });
    },
    save(path, body) {
      return axios.put('/api' + path, body);
    },
    saveAddress(street) {
      return this.save('/user/address', { street });
    },
  },
};
</script>
