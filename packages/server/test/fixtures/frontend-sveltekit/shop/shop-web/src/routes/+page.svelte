<script lang="ts">
  import { post } from '$lib/api';
  import { env } from '$env/dynamic/public';

  let { data } = $props();
  async function buy(sku: string) {
    await post('/api/orders', { sku });
    await fetch(`${env.PUBLIC_API_URL}/catalog/products/${sku}`);
  }
</script>

{#each data.products as p}
  <button onclick={() => buy(p.sku)}>{p.name}</button>
{/each}
