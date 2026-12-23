<template>
  <p>{{ order }}</p>
</template>

<script setup lang="ts">
const route = useRoute();
const { data: order } = await useFetch(() => `/api/orders/${route.params.id}`);
</script>
