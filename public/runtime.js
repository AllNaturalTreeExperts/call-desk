/* Standalone runtime for the Call Desk page.
   The page was first built to run inside Claude, where it gets its data store, CallRail and transcript reading from window.claude.
   Here the same four services are provided by this app's own server, so the page code is unchanged. */
(function () {
  const api = async (method, url, body) => {
    const r = await fetch(url, { method, credentials: "same-origin", headers: body ? { "content-type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
    if (r.status === 401) { location.href = "/login"; throw { code: "session_expired" }; }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw { code: j.error || "error", message: j.message, retryable: r.status >= 500 && r.status !== 502, retryAfterMs: 4000 };
    return j;
  };
  const me = api("GET", "/api/me");
  window.CD = { api, me };

  /* ---- data store with the small part of the Firestore-style interface the page uses ---- */
  const cache = {}, listeners = {}, loaded = {}, since = {};
  const snap = (id, data) => ({ id, exists: data !== undefined, data: () => data });
  const load = coll => loaded[coll] || (loaded[coll] = api("GET", "/api/docs/" + coll).then(j => { cache[coll] = new Map(j.docs.map(d => [d.id, d.data])); since[coll] = j.now; }));
  const emit = (coll, ids) => (listeners[coll] || []).forEach(l => l(ids));
  async function poll(coll) {
    try { const j = await api("GET", "/api/docs/" + coll + "?since=" + encodeURIComponent(since[coll])); since[coll] = j.now;
      if (j.docs.length) { j.docs.forEach(d => cache[coll].set(d.id, d.data)); emit(coll, j.docs.map(d => d.id)); } } catch (_) {}
  }
  const watching = {};
  function watch(coll, fn) { (listeners[coll] = listeners[coll] || []).push(fn); if (!watching[coll]) { watching[coll] = true; load(coll).then(() => setInterval(() => poll(coll), 20000)); } }
  function query(coll, st) {
    let rows = Array.from(cache[coll].entries());
    (st.where || []).forEach(([f, op, v]) => { rows = rows.filter(([, d]) => { const x = d[f]; return op === "<=" ? x <= v : op === "<" ? x < v : op === ">=" ? x >= v : op === ">" ? x > v : op === "==" ? x === v : true; }); });
    if (st.order) { const [f, dir] = st.order; rows.sort((a, b) => (a[1][f] < b[1][f] ? -1 : a[1][f] > b[1][f] ? 1 : 0) * (dir === "desc" ? -1 : 1)); }
    if (st.limit) rows = rows.slice(0, st.limit);
    return rows;
  }
  const qsnap = rows => ({ docs: rows.map(([id, d]) => snap(id, d)), size: rows.length, metadata: { fromCache: false } });
  function ref(coll, st) {
    return {
      where: (f, op, v) => ref(coll, Object.assign({}, st, { where: (st.where || []).concat([[f, op, v]]) })),
      orderBy: (f, dir) => ref(coll, Object.assign({}, st, { order: [f, dir || "asc"] })),
      limit: n => ref(coll, Object.assign({}, st, { limit: n })),
      get: () => load(coll).then(() => qsnap(query(coll, st))),
      doc: id => docRef(coll + "/" + (id || (Date.now().toString(36) + Math.random().toString(36).slice(2, 10)))),
      onSnapshot(cb, err) {
        let first = true;
        watch(coll, ids => { if (first) return; cb(qsnap(ids.filter(i => cache[coll].has(i)).map(i => [i, cache[coll].get(i)]))); });
        load(coll).then(() => { first = false; cb(qsnap(query(coll, st))); }).catch(e => err && err(e));
      },
    };
  }
  function docRef(p) {
    const i = p.indexOf("/"), coll = p.slice(0, i), id = p.slice(i + 1), url = "/api/docs/" + coll + "/" + encodeURIComponent(id);
    const big = coll === "transcripts";   // transcripts are fetched one at a time, never as a whole list
    const local = d => { if (!big && cache[coll]) { if (d === undefined) cache[coll].delete(id); else cache[coll].set(id, d); emit(coll, [id]); } };
    return {
      id,
      async get() { if (big) { const j = await api("GET", url); return snap(id, j.missing ? undefined : j.data); } await load(coll); return snap(id, cache[coll].get(id)); },
      async set(d) { await api("PUT", url, d); local(d); },
      async update(d) { await api("PATCH", url, d); if (!big && cache[coll]) local(Object.assign({}, cache[coll].get(id), d)); },
      async delete() { await api("DELETE", url); local(undefined); },
      onSnapshot(cb, err) { watch(coll, ids => { if (ids.includes(id)) cb(snap(id, cache[coll].get(id))); }); load(coll).then(() => cb(snap(id, cache[coll].get(id)))).catch(e => err && err(e)); },
    };
  }
  const db = { doc: docRef, collection: c => ref(c, {}) };

  window.claude = {
    use(name) {
      if (name === "db") return me.then(() => db);
      if (name === "user") return me.then(u => ({ canEdit: async () => u.role === "manager" || u.role === "owner", role: u.role, name: u.name, email: u.email }));
      // Managers and owners can pull from CallRail and have calls read; CSRs see what has already been pulled.
      if (name === "mcp") return me.then(u => { if (u.role === "csr") throw { code: "not_granted" }; return { callTool: async (server, tool, input) => ({ payload: await api("POST", "/api/callrail/" + tool, input) }) }; });
      if (name === "sample") return me.then(u => { if (u.role === "csr") throw { code: "not_granted" }; return { json: async prompt => (await api("POST", "/api/sample", { prompt })).json }; });
      return Promise.reject({ code: "unknown" });
    },
  };
})();
