import axios from 'axios';
import { API_URL } from '../config';

export const http = axios.create({ baseURL: `${API_URL}/api`, timeout: 5000 });

http.interceptors.request.use((cfg) => {
  cfg.headers.Authorization = `Bearer ${localStorage.getItem('token')}`;
  return cfg;
});
