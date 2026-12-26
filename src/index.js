// Basic-auth gate for the private PitchPredict site.
// SITE_USER / SITE_PASS are Cloudflare secrets (set in the dashboard, never in git).
// If they are not set, every request is refused (fail closed).
function eq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  let d = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) d |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return d === 0;
}
function deny() {
  return new Response('Login required', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="PitchPredict", charset="UTF-8"', 'Cache-Control': 'no-store' },
  });
}
export default {
  async fetch(request, env) {
    if (!env.SITE_USER || !env.SITE_PASS) return new Response('Not configured', { status: 503 });
    const h = request.headers.get('Authorization') || '';
    if (!h.startsWith('Basic ')) return deny();
    let dec = '';
    try { dec = atob(h.slice(6)); } catch (e) { return deny(); }
    const i = dec.indexOf(':');
    if (i < 0 || !(eq(dec.slice(0, i), env.SITE_USER) & eq(dec.slice(i + 1), env.SITE_PASS))) return deny();
    const res = await env.ASSETS.fetch(request);
    const out = new Response(res.body, res);
    out.headers.set('Cache-Control', 'no-store');
    out.headers.set('X-Robots-Tag', 'noindex');
    return out;
  },
};
