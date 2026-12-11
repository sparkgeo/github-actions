// Two-tenant notes app for the e2e-ai fixture. Each user sees only their own
// notes; LEAKY=1 drops the owner check so the tenant-isolation spec has a
// cross-tenant read to find. Users come from E2E_TEST_USER / _PASSWORD and
// E2E_TEST_USER_2 / _PASSWORD_2.
import crypto from 'node:crypto';
import http from 'node:http';

const port = Number(process.env.PORT || 4173);
const users = new Map([
  [process.env.E2E_TEST_USER || 'alice', process.env.E2E_TEST_PASSWORD || 'alice-password'],
  [process.env.E2E_TEST_USER_2 || 'bob', process.env.E2E_TEST_PASSWORD_2 || 'bob-password'],
]);
const sessions = new Map();
const notes = new Map();
const escape = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const page = (title, body) =>
  `<!doctype html><html><head><title>${escape(title)}</title></head><body>${body}</body></html>`;

function form(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (chunk) => { data += chunk; });
    req.on('end', () => resolve(new URLSearchParams(data)));
  });
}

http
  .createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const sid = /(?:^|;\s*)sid=([a-f0-9]+)/.exec(req.headers.cookie || '')?.[1];
    const user = sessions.get(sid);
    const send = (status, html, headers = {}) => {
      res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', ...headers });
      res.end(html);
    };

    if (req.method === 'POST' && url.pathname === '/login') {
      const f = await form(req);
      if (users.get(f.get('username')) !== f.get('password')) return send(401, page('Sign in', '<p>Wrong user name or password</p>'));
      const id = crypto.randomBytes(16).toString('hex');
      sessions.set(id, f.get('username'));
      return send(303, '', { Location: '/', 'Set-Cookie': `sid=${id}; HttpOnly; Path=/; SameSite=Lax` });
    }
    if (!user) {
      return send(url.pathname === '/' ? 200 : 401, page('Sign in',
        '<h1>Sign in</h1><form method="post" action="/login">' +
        '<label>User name <input name="username"></label> <label>Password <input name="password" type="password"></label> ' +
        '<button type="submit">Sign in</button></form>'));
    }
    if (req.method === 'POST' && url.pathname === '/notes') {
      const f = await form(req);
      const id = crypto.randomBytes(8).toString('hex');
      notes.set(id, { owner: user, title: f.get('title') || 'Untitled' });
      return send(303, '', { Location: `/notes/${id}` });
    }
    const match = /^\/notes\/([a-f0-9]+)$/.exec(url.pathname);
    if (match) {
      const note = notes.get(match[1]);
      if (!note || (note.owner !== user && process.env.LEAKY !== '1')) return send(404, page('Not found', '<h1>Not found</h1>'));
      return send(200, page(note.title, `<h1>${escape(note.title)}</h1><p>Owner: ${escape(note.owner)}</p><a href="/">Back to my notes</a>`));
    }
    const mine = [...notes].filter(([, n]) => n.owner === user);
    return send(200, page('My notes',
      `<h1>Notes of ${escape(user)}</h1><ul>${mine.map(([id, n]) => `<li><a href="/notes/${id}">${escape(n.title)}</a></li>`).join('')}</ul>` +
      '<form method="post" action="/notes"><label>Title <input name="title"></label> <button type="submit">Add note</button></form>' +
      '<a href="/about">About</a>'));
  })
  .listen(port, '127.0.0.1', () => console.log(`notes app on http://127.0.0.1:${port}`));
