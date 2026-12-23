<template>
  <div id="app">
    <product-list />
    <!-- <script>fetch('/never')</script> -->
  </div>
</template>

<script>
import ProductList from './components/ProductList';

export default {
  name: 'App',
  components: { ProductList },
};
</script>

<style scoped>
#app { color: #222; }
</style>
