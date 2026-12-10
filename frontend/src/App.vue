<script setup lang="ts">
// App.vue 只做壳，布局由 Layout.vue 负责；AppDialog 是全站统一的提示/确认对话框
import AppDialog from './components/AppDialog.vue'
</script>

<template>
  <router-view />
  <AppDialog />
</template>
