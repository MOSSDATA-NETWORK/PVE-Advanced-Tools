import { createApp } from 'vue'
import App from './App.vue'
import router from './router'
import { initializeTheme } from './theme'
import './styles/apple.css'
import './styles/console.css'

initializeTheme()
createApp(App).use(router).mount('#app')
