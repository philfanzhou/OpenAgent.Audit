// 控制台路由路径：路由表、导航守卫与登录后跳转共用同一份字面量，
// 避免同一路径在多处各写一份后彼此漂移。

export const LOGIN_PATH = '/login'
export const SESSIONS_PATH = '/sessions'
export const SESSION_DETAIL_PATH = '/sessions/:id'
export const AUDIT_LOG_PATH = '/audit-log'
export const METRICS_PATH = '/metrics'
