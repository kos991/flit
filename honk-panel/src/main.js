import { createApp } from 'vue'
import { createPinia } from 'pinia'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import { useAuthStore, useDataStore } from './store'
import { setUnauthorizedHandler } from './api/honk.js'
import { initTheme } from './theme'
import { extractNetworkConfirmNonce } from './networkConfig'
import './style.css'

import Overview from './views/Overview.vue'
import Nodes from './views/Nodes.vue'
import Rules from './views/Rules.vue'
import Settings from './views/Settings.vue'
import Login from './views/Login.vue'

const routes = [
  { path: '/', redirect: '/overview' },
  { path: '/login', component: Login, meta: { public: true } },
  { path: '/overview', component: Overview },
  { path: '/nodes', component: Nodes },
  { path: '/nodes/:id', redirect: '/nodes' },
  { path: '/rules', component: Rules },
  { path: '/dns', redirect: '/settings' },
  { path: '/settings', component: Settings },
]

const router = createRouter({ history: createWebHashHistory(), routes })

const pinia = createPinia()
// Apply the browser-only preference before the first render.
initTheme()
document.documentElement.classList.toggle('compact', localStorage.getItem('honk.compact') === 'true')
const app = createApp(App)
app.use(pinia)

const auth = useAuthStore(pinia)
const data = useDataStore(pinia)
setUnauthorizedHandler(() => {
  auth.authed = false
  if (router.currentRoute.value.path !== '/login') {
    router.replace('/login').catch(() => {})
  }
})
const confirmNonce = typeof window !== 'undefined' ? extractNetworkConfirmNonce(window.location.search) : ''
if (confirmNonce) {
  data.confirmNetworkWithNonce(confirmNonce)
}

// honk UI hosting rewrites unknown paths to /ui/, so a hash router keeps
// deep links working without any server-side rules.
router.beforeEach((to) => {
  if (!to.meta.public && !auth.authed) return '/login'
  if (to.path === '/login' && auth.authed) return '/overview'
  return true
})

app.use(router)
app.mount('#app')
