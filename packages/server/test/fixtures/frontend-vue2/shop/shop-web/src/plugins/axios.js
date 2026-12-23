import Vue from 'vue';
import axios from 'axios';

const http = axios.create({ baseURL: process.env.VUE_APP_API_URL || 'http://localhost:3000/api' });
http.interceptors.request.use((config) => {
  config.headers.Authorization = `Bearer ${localStorage.getItem('token')}`;
  return config;
});

Vue.prototype.$http = http;
export default http;
