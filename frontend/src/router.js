import { createRouter, createWebHistory } from 'vue-router'
import { api } from './api'
import { auth, setPrincipal, clearPrincipal } from './store'
import {
  LOGIN_PATH,
  SESSIONS_PATH,
  SESSION_DETAIL_PATH,
  AUDIT_LOG_PATH,
  METRICS_PATH
} from './routePaths'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', redirect: SESSIONS_PATH },
    { path: LOGIN_PATH, name: 'login', component: () => import('./views/LoginView.vue'), meta: { public: true } },
    { path: SESSIONS_PATH, name: 'sessions', component: () => import('./views/SessionsView.vue') },
    { path: SESSION_DETAIL_PATH, name: 'session-detail', component: () => import('./views/SessionDetailView.vue') },
    { path: AUDIT_LOG_PATH, name: 'audit-log', component: () => import('./views/AuditLogView.vue') },
    { path: METRICS_PATH, name: 'metrics', component: () => import('./views/MetricsView.vue') },
    { path: '/:pathMatch(.*)*', redirect: SESSIONS_PATH }
  ]
})

router.beforeEach(async (to) => {
  if (to.meta.public) return true
  if (!auth.loaded) {
    try {
      setPrincipal(await api.me())
    } catch {
      clearPrincipal()
      return { path: LOGIN_PATH, query: to.fullPath !== '/' ? { redirect: to.fullPath } : {} }
    }
  }
  if (auth.isAdmin) return true
  if (to.path === AUDIT_LOG_PATH || to.path === METRICS_PATH) return { path: SESSIONS_PATH }
  return true
})

export default router