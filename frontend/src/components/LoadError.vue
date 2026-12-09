<script setup lang="ts">
defineProps<{ message: string }>()
defineEmits<{ retry: [] }>()
</script>

<template>
  <div class="card empty-state" role="alert">
    <p>{{ message }}</p>
    <button class="btn btn-secondary" @click="$emit('retry')">重试</button>
  </div>
</template>
