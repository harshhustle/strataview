<script setup lang="ts">
const config = useRuntimeConfig();
const { $backend } = useNuxtApp();
const { data: products } = await useFetch(`${config.public.apiBase}/products`);
const { data: me } = await useFetch('/api/me');
const { data: extra } = await useAsyncData('extra', () => $backend('/products/featured'));

async function track(name: string) {
  await $fetch('/api/events', { method: 'post', body: { name } });
}
</script>

<template>
  <button @click="track('buy')">{{ products }}</button>
</template>
