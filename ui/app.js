// SPDX-License-Identifier: Apache-2.0

// The page. The server searches GitHub and classifies each pull request; this file
// filters, sorts and shows them. Everything that changes the view is kept in the address.

const $ = (id) => document.getElementById(id);

// Builds an element. Text always goes in as text nodes, never as markup.
function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs || {})) {
        if (value == null || value === false) continue;
        if (name.startsWith('on')) el.addEventListener(name.slice(2), value);
        else el.setAttribute(name, value === true ? '' : value);
    }
    for (const kid of kids.flat(Infinity)) {
        if (kid == null || kid === false || kid === '') continue;
        el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
}

// A link that leaves nudge. Only GitHub addresses become links.
function out(href, text, cls) {
    const ok = typeof href === 'string' && href.startsWith('https://github.com/');
    return h('a', { href: ok ? href : null, class: cls, target: '_blank', rel: 'noopener noreferrer' }, text);
}

const NAMES = {
    ping: { direct: 'a person asked', owners: 'through owners files', team: 'through a team', mention: 'mentioned, not read', none: 'not pinged' },
    why: {
        requested: 'review requested', team: 'team requested', assigned: 'assigned', mentioned: 'mentioned',
        owner: 'owner of touched files', reviewed: 'reviewed before', commented: 'commented before', author: 'author',
    },
    role: { approver: 'approver', reviewer: 'reviewer', parent: 'parent directory only', none: 'none' },
    turn: { new: 'not looked yet', changed: 'changed since last look', author: 'waiting on author', done: 'approved earlier', own: 'own pull request' },
    state: {
        'needs-approve': 'needs approval', 'needs-other-approver': 'needs another approver', 'needs-lgtm': 'needs lgtm',
        'needs-review': 'needs review', 'changes-requested': 'changes requested', approved: 'approved', blocked: 'blocked',
    },
    ci: { passing: 'passing', failing: 'failing', pending: 'running', unknown: 'not all read', none: 'no results' },
    akind: { member: 'member', collaborator: 'collaborator', contributor: 'contributor', 'first-time': 'first-time', outside: 'outside', bot: 'bot' },
};
const ORDER = {
    ping: ['direct', 'owners', 'team', 'mention', 'none'],
    why: ['requested', 'team', 'assigned', 'mentioned', 'owner', 'reviewed', 'commented', 'author'],
    role: ['approver', 'reviewer', 'parent', 'none'],
    turn: ['changed', 'new', 'author', 'done', 'own'],
    state: ['needs-approve', 'needs-lgtm', 'needs-review', 'needs-other-approver', 'changes-requested', 'approved', 'blocked'],
    size: ['XS', 'S', 'M', 'L', 'XL', 'XXL'],
    wait: ['<1d', '1-7d', '7-14d', '14-30d', '>30d', 'not waiting'],
    age: ['<1d', '1-7d', '7-30d', '30-90d', '>90d'],
    ci: ['passing', 'failing', 'pending', 'unknown', 'none'],
};
const WAIT_STEPS = [[1, '<1d'], [7, '1-7d'], [14, '7-14d'], [30, '14-30d'], [Infinity, '>30d']];
const AGE_STEPS = [[1, '<1d'], [7, '1-7d'], [30, '7-30d'], [90, '30-90d'], [Infinity, '>90d']];
const LABEL_GROUPS = ['sig', 'kind', 'area', 'priority'];

const FACETS = [
    { key: 'ping', title: 'Ping (estimate)', get: (r) => [r.ping] },
    { key: 'why', title: 'Facts', get: (r) => r.reasons },
    { key: 'role', title: 'Role for the files', get: (r) => [r.owner.role] },
    { key: 'turn', title: 'Whose move (estimate)', get: (r) => [r.turn] },
    { key: 'state', title: 'State', get: (r) => [r.state] },
    { key: 'block', title: 'Held up by', get: (r) => r.blockers },
    { key: 'size', title: 'Size (real lines)', get: (r) => [r.size] },
    { key: 'wait', title: 'Waiting', get: (r) => [r.waitBucket] },
    { key: 'age', title: 'Age', get: (r) => [r.ageBucket] },
    { key: 'ci', title: 'Tests', get: (r) => [r.ci.state] },
    { key: 'sig', title: 'SIG', get: (r) => r.byPrefix.sig },
    { key: 'kind', title: 'Kind', get: (r) => r.byPrefix.kind },
    { key: 'area', title: 'Area', get: (r) => r.byPrefix.area },
    { key: 'priority', title: 'Priority', get: (r) => r.byPrefix.priority },
    { key: 'label', title: 'Other labels', get: (r) => r.byPrefix.other },
    { key: 'akind', title: 'Author is', get: (r) => [r.author_kind] },
    { key: 'author', title: 'Author', get: (r) => [r.author] },
    { key: 'base', title: 'Base branch', get: (r) => [r.base] },
    { key: 'ms', title: 'Milestone', get: (r) => [r.milestone || 'none'] },
];
// Group names and values come from the address, so lookups must not reach Object.prototype.
const FACET = Object.assign(Object.create(null), Object.fromEntries(FACETS.map((f) => [f.key, f])));
const label = (group, value) => (NAMES[group] && Object.hasOwn(NAMES[group], value) ? NAMES[group][value] : value);

const PRESETS = [
    ['all', ''],
    ['ready for approval', 'state:needs-approve'],
    ['changed since last look', 'turn:changed;-state:blocked'],
    ['new direct pings', 'ping:direct;turn:new;-state:blocked'],
    ['quick wins', 'size:XS,S;ci:passing;turn:new,changed;-state:blocked,approved'],
    ['waiting over 14 days', 'wait:14-30d,>30d;-state:blocked'],
    ['waiting on author', 'turn:author,done'],
    ['blocked', 'state:blocked'],
];

const rank = (group, value) => {
    const i = (ORDER[group] || []).indexOf(value);
    return i < 0 ? 99 : i;
};
const COLUMNS = [
    { key: 'score', title: 'Score', num: true, val: (r) => r.score, tip: 'A plain sum; hover a row to see its parts' },
    { key: 'pr', title: 'Pull request', val: (r) => r.number, tip: 'Sort by number' },
    { key: 'ping', title: 'Ping', val: (r) => -(rank('ping', r.ping) * 10 + rank('role', r.owner.role)), tip: 'An estimate; hover a row for the evidence' },
    { key: 'turn', title: 'Whose move', val: (r) => -rank('turn', r.turn), tip: 'An estimate from the last review, comment and push' },
    { key: 'state', title: 'State', val: (r) => -rank('state', r.state) },
    { key: 'size', title: 'Size', num: true, val: (r) => r.real_lines, tip: 'Changed lines without vendored, generated, lock and testdata files' },
    { key: 'wait', title: 'Waiting', num: true, val: (r) => r.waitDays ?? -1, tip: 'How long the pull request has waited on the user' },
    { key: 'age', title: 'Age', num: true, val: (r) => r.ageDays },
    { key: 'upd', title: 'Updated', num: true, val: (r) => -r.updatedDays },
];

let cfg = null;
let data = null;
let rows = [];
let shown = [];
let selected = -1;
let busy = null;
let failure = null;
let searchSeq = 0;
// nudge answers its API only to requests with this header, which a page of another site cannot set.
const FROM_PAGE = { 'X-Nudge-Page': '1' };
const expanded = new Set();
const view = { repo: '', user: '', q: '', sort: '-score', f: '', t: '', stats: false };

// --- address bar ---

// Like encodeURIComponent, but keeps the characters of a search query readable.
function enc(value) {
    return encodeURIComponent(value).replace(/%20/g, '+').replace(/%(3A|2C|3B|2F|40|28|29)/g, (m) => decodeURIComponent(m));
}

// Applies `change` to the parts of a query that are outside double quotes.
const outsideQuotes = (q, change) => q.split('"').map((part, i) => (i % 2 ? part : change(part))).join('"');

// `@me` stands for the user. The box shows the id itself, as `@dims`, so that it is plain whose
// queue is searched. GitHub reads `@dims` the same as `dims`.
function expandMe(q, user) {
    return user ? outsideQuotes(q, (part) => part.replace(/@me(?=$|[\s)])/gi, `@${user}`)) : q;
}

// Moves a query to another id: `review-requested:@dims` becomes `review-requested:@octocat`.
// An id written without the `@` names a fixed person and stays.
function retarget(q, from, to) {
    if (!from || !to || from.toLowerCase() === to.toLowerCase()) return q;
    const id = new RegExp(`@${from.replace(/[^a-z0-9-]/gi, '')}(?=$|[\\s),])`, 'gi');
    return outsideQuotes(q, (part) => part.replace(id, `@${to}`));
}

function readAddress() {
    const p = new URLSearchParams(location.search);
    const user = p.get('user') || cfg.user;
    return {
        repo: p.get('repo') || cfg.repo,
        user,
        q: expandMe(p.get('q') ?? cfg.query, user),
        sort: p.get('sort') || '-score',
        f: p.get('f') || '',
        t: p.get('t') || '',
        stats: p.get('stats') === '1',
    };
}

// Repo, user and query are always written, so the address means the same on any nudge.
function writeAddress(push) {
    const parts = [`repo=${enc(view.repo)}`, `user=${enc(view.user)}`, `q=${enc(view.q)}`];
    if (view.sort !== '-score') parts.push(`sort=${enc(view.sort)}`);
    if (view.f) parts.push(`f=${enc(view.f)}`);
    if (view.t) parts.push(`t=${enc(view.t)}`);
    if (view.stats) parts.push('stats=1');
    const address = `${location.pathname}?${parts.join('&')}`;
    if (address !== location.pathname + location.search) history[push ? 'pushState' : 'replaceState'](null, '', address);
}

// Filters are written as `group:value,value;-group:value`; a leading `-` leaves values out.
function parseFilters(text) {
    const picked = Object.create(null);
    for (const part of text.split(';')) {
        const leaveOut = part.startsWith('-');
        const body = leaveOut ? part.slice(1) : part;
        const colon = body.indexOf(':');
        if (colon < 1 || !FACET[body.slice(0, colon)]) continue;
        const entry = (picked[body.slice(0, colon)] ??= { inc: new Set(), exc: new Set() });
        for (const raw of body.slice(colon + 1).split(',')) {
            let value = raw;
            try { value = decodeURIComponent(raw); } catch { /* keep the raw text */ }
            if (value) (leaveOut ? entry.exc : entry.inc).add(value);
        }
    }
    return picked;
}

function formatFilters(picked) {
    const esc = (v) => v.replace(/[%,;]/g, (c) => encodeURIComponent(c));
    const parts = [];
    for (const { key } of FACETS) {
        const entry = picked[key];
        if (entry?.inc.size) parts.push(`${key}:${[...entry.inc].sort().map(esc).join(',')}`);
        if (entry?.exc.size) parts.push(`-${key}:${[...entry.exc].sort().map(esc).join(',')}`);
    }
    return parts.join(';');
}

const canonical = (text) => formatFilters(parseFilters(text));

// --- rows ---

function prepare(r, now) {
    const days = (ts) => (ts ? Math.max(0, now - Date.parse(ts) / 1000) / 86400 : null);
    const step = (d, steps) => steps.find(([max]) => d < max)[1];
    r.ageDays = days(r.created);
    r.updatedDays = days(r.updated);
    r.waitDays = days(r.waiting_since);
    r.ageBucket = step(r.ageDays, AGE_STEPS);
    r.waitBucket = r.waitDays == null ? 'not waiting' : step(r.waitDays, WAIT_STEPS);
    r.byPrefix = { sig: [], kind: [], area: [], priority: [], other: [] };
    for (const { name } of r.labels) {
        const slash = name.indexOf('/');
        const prefix = slash > 0 ? name.slice(0, slash) : '';
        if (LABEL_GROUPS.includes(prefix)) r.byPrefix[prefix].push(name.slice(slash + 1));
        else if (prefix !== 'size') r.byPrefix.other.push(name);
    }
    r.hay = [`#${r.number}`, r.title, r.author, r.base, r.milestone, ...r.labels.map((l) => l.name), ...r.dirs.map((d) => d[0]), ...r.owner.files.map((f) => f.file)]
        .join(' ').toLowerCase();
    return r;
}

function passes(r, picked, words, skipGroup) {
    if (words.some((w) => !r.hay.includes(w))) return false;
    for (const [group, entry] of Object.entries(picked)) {
        if (group === skipGroup) continue;
        const values = FACET[group].get(r);
        if (entry.inc.size && !values.some((v) => entry.inc.has(v))) return false;
        if (values.some((v) => entry.exc.has(v))) return false;
    }
    return true;
}

const wordsOf = (text) => text.toLowerCase().split(/\s+/).filter(Boolean);

function sortRows(list) {
    const desc = view.sort.startsWith('-');
    const column = COLUMNS.find((c) => c.key === view.sort.replace(/^-/, '')) || COLUMNS[0];
    const sign = desc ? -1 : 1;
    return list.sort((a, b) => sign * (column.val(a) - column.val(b)) || b.score - a.score || b.number - a.number);
}

function span(d) {
    if (d == null) return '';
    if (d < 1 / 24) return `${Math.max(1, Math.round(d * 1440))}m`;
    if (d < 1) return `${Math.round(d * 24)}h`;
    if (d < 60) return `${Math.round(d)}d`;
    if (d < 730) return `${Math.round(d / 30.4)}mo`;
    return `${(d / 365).toFixed(1)}y`;
}

const count = (n) => n.toLocaleString('en-US');
const day = (ts) => (ts || '').slice(0, 10);

// --- drawing ---

function draw() {
    drawWho();
    const picked = parseFilters(view.f);
    const words = wordsOf(view.t);
    shown = sortRows(rows.filter((r) => passes(r, picked, words)));
    if (selected >= shown.length) selected = -1;
    drawStatus();
    drawPresets(words);
    drawFacets(picked, words);
    drawStats();
    drawTable();
    hideCard();
}

function drawStatus() {
    const status = $('status');
    status.replaceChildren();
    if (busy) {
        const p = busy.progress;
        status.append(p?.phase ? `${p.phase}${p.total ? ` ${Math.min(p.done, p.total)} of ${p.total}` : ''}…` : 'asking GitHub…');
        return;
    }
    if (failure) {
        status.append(h('span', { class: 'error' }, failure.message), ' ');
        if (failure.login) status.append(h('a', { href: loginAddress() }, 'Log in with GitHub'));
        // Before a login the page says who may log in, what nudge reads and what it keeps.
        const about = failure.login && !cfg.login ? cfg.about || [] : [];
        const items = about.map((line) => h('li', null, line));
        if (about.length && cfg.revoke_url) items.push(h('li', null, 'You can withdraw the access at any time at ', h('a', { href: cfg.revoke_url }, cfg.revoke_url), '.'));
        $('notes').replaceChildren(...items);
        return;
    }
    if (!data) return;
    const bits = [data.total === 1 ? '1 pull request matches' : `${count(data.total)} pull requests match`];
    if (data.capped) bits.push(`the first ${count(rows.length)} are loaded, which is all GitHub search returns`);
    if (shown.length !== rows.length) bits.push(`${count(shown.length)} shown`);
    bits.push(`${(data.took_ms / 1000).toFixed(1)}s`);
    bits.push(data.fetched === rows.length ? 'all fresh' : `${data.fetched} fetched, the rest read up to ${span(data.oldest_secs / 86400)} ago`);
    if (data.rate) bits.push(`${count(data.rate.remaining)} API points left`);
    if (rows.length) bits.push(data.owners.kind === 'none' ? 'no owners files found' : `${data.owners.kind}: ${data.owners.files} files`);
    status.append(...bits.map((b) => h('span', null, b)),
        h('a', { href: '#', onclick: (e) => { e.preventDefault(); search(true); } }, 'refresh'),
        h('a', { href: '#', id: 'copy', onclick: copyAddress }, 'copy link'));
    const notes = $('notes');
    notes.replaceChildren(...data.warnings.map((w) => h('li', null, w)));
}

function drawPresets(words) {
    const here = canonical(view.f);
    $('presets').replaceChildren(...PRESETS.map(([name, filters]) => {
        const picked = parseFilters(filters);
        const n = rows.filter((r) => passes(r, picked, words)).length;
        return h('a', { href: '#', class: canonical(filters) === here ? 'on' : null, onclick: (e) => { e.preventDefault(); change({ f: canonical(filters) }); } },
            name, ' ', h('span', { class: 'n' }, n));
    }));
}

function drawFacets(picked, words) {
    const nav = $('facets');
    nav.replaceChildren(h('p', { class: 'hint' }, 'Click a value to show only its rows. Alt-click leaves its rows out.'));
    for (const facet of FACETS) {
        const entry = picked[facet.key] || { inc: new Set(), exc: new Set() };
        const counts = new Map();
        for (const r of rows) {
            if (!passes(r, picked, words, facet.key)) continue;
            for (const v of facet.get(r)) counts.set(v, (counts.get(v) || 0) + 1);
        }
        for (const v of [...entry.inc, ...entry.exc]) if (!counts.has(v)) counts.set(v, 0);
        const all = new Set(rows.flatMap((r) => facet.get(r)));
        if (all.size < 2 && !entry.inc.size && !entry.exc.size) continue;
        const order = ORDER[facet.key];
        let values = [...counts.keys()].sort((a, b) => (order ? rank(facet.key, a) - rank(facet.key, b) : counts.get(b) - counts.get(a) || a.localeCompare(b)));
        const cut = !order && !expanded.has(facet.key) && values.length > 8;
        if (cut) values = values.filter((v, i) => i < 8 || entry.inc.has(v) || entry.exc.has(v));
        const drop = () => {
            const rest = parseFilters(view.f);
            delete rest[facet.key];
            change({ f: formatFilters(rest) });
        };
        nav.append(h('h2', null, facet.title,
            entry.inc.size + entry.exc.size > 0 && h('a', { href: '#', onclick: (e) => { e.preventDefault(); drop(); } }, 'clear')));
        for (const v of values) {
            const [on, off] = [entry.inc.has(v), entry.exc.has(v)];
            // The box shows the state and takes no clicks itself: checked shows only these, a dash leaves them out.
            const box = h('input', { type: 'checkbox', checked: on, tabindex: '-1', 'aria-hidden': 'true' });
            box.indeterminate = off;
            nav.append(h('a', {
                href: '#', class: on ? 'on' : off ? 'off' : counts.get(v) ? null : 'zero', role: 'checkbox', 'aria-checked': on ? 'true' : off ? 'mixed' : 'false',
                title: on || off ? 'Click to clear' : 'Click to show only these; Alt-click to leave them out',
                onclick: (e) => { e.preventDefault(); pick(facet.key, v, e.altKey || e.metaKey || e.ctrlKey); },
            }, box, h('span', { class: 'v' }, label(facet.key, v)), h('span', { class: 'n' }, counts.get(v))));
        }
        if (cut) nav.append(h('a', { href: '#', class: 'more', onclick: (e) => { e.preventDefault(); expanded.add(facet.key); draw(); } }, `${counts.size - values.length} more`));
    }
}

function drawStats() {
    const table = $('stats');
    table.hidden = !view.stats || !shown.length;
    $('stats-toggle').textContent = view.stats ? 'hide stats' : 'stats';
    if (table.hidden) return;
    const waiting = shown.filter((r) => r.waitDays != null).sort((a, b) => a.waitDays - b.waitDays);
    const tally = (group) => (ORDER[group] || []).map((v) => [v, shown.filter((r) => FACET[group].get(r).includes(v)).length]).filter(([, n]) => n)
        .map(([v, n]) => `${label(group, v)} ${n}`).join(', ');
    const lines = [
        ['pull requests', `${shown.length} of ${rows.length} loaded`],
        ['waiting', waiting.length ? `${waiting.length}; median ${span(waiting[Math.floor(waiting.length / 2)].waitDays)}, longest ${span(waiting.at(-1).waitDays)} (#${waiting.at(-1).number})` : '0'],
        ['lines to read', `${count(shown.reduce((s, r) => s + r.real_lines, 0))} real of ${count(shown.reduce((s, r) => s + r.additions + r.deletions, 0))} changed, in ${count(shown.reduce((s, r) => s + r.files, 0))} files`],
        ['ping', tally('ping')],
        ['whose move', tally('turn')],
        ['state', tally('state')],
        ['size', tally('size')],
        ['age', tally('age')],
    ];
    table.replaceChildren(...lines.map(([name, value]) => h('tr', null, h('th', null, name), h('td', null, value))));
}

function drawHead() {
    const key = view.sort.replace(/^-/, '');
    const desc = view.sort.startsWith('-');
    $('head').replaceChildren(...COLUMNS.map((c) => h('th', { class: [`c-${c.key}`, c.num && 'num', c.key === key && 'sorted'].filter(Boolean).join(' ') },
        h('a', { href: '#', title: c.tip, onclick: (e) => { e.preventDefault(); change({ sort: c.key === key && desc ? c.key : `-${c.key}` }); } },
            c.title, c.key === key ? (desc ? ' ▾' : ' ▴') : ''))));
}

function drawTable() {
    drawHead();
    const active = Object.keys(parseFilters(view.f)).length + (view.t ? 1 : 0);
    $('clear').hidden = !active;
    $('clear').textContent = active === 1 ? 'clear 1 filter' : `clear ${active} filters`;
    const approx = (r) => r.history_partial && h('span', { class: 'approx', title: 'Only the end of a long thread was read, so an older ping may be missing' }, ' ~');
    $('rows').replaceChildren(...shown.map((r, i) => {
        const dim = r.state === 'blocked' || r.turn === 'author' || r.turn === 'done';
        const tags = [...LABEL_GROUPS.flatMap((g) => r.byPrefix[g].map((v) => `${g}/${v}`))];
        const meta = [h('a', { href: `https://github.com/${encodeURIComponent(r.author)}`, target: '_blank', rel: 'noopener noreferrer' }, r.author),
            r.author_kind !== 'member' && r.author_kind !== 'contributor' && r.author_kind, r.base !== 'master' && r.base !== 'main' && `into ${r.base}`,
            r.milestone, tags.join(' ')].filter(Boolean);
        const role = [r.owner.role !== 'none' && (r.owner.role === 'parent' ? 'parent owner' : r.owner.role), r.reasons.includes('assigned') && 'assigned'].filter(Boolean);
        const held = r.blockers;
        const sub = (text) => text && h('span', { class: 'sub', title: text }, text);
        const since = r.turn_why.split(': ').slice(1).join(': ').replace('the author commented', 'author replied');
        const partial = r.files_partial ? '≥' : '';
        return h('tr', { 'data-i': i, class: [dim && 'dim', i === selected && 'sel'].filter(Boolean).join(' ') || null },
            h('td', { class: 'num' }, r.score),
            h('td', null, h('span', { class: 'prn' }, `#${r.number}`), out(r.url, r.title, 'title'),
                h('span', { class: 'meta' }, meta.map((m) => h('span', null, m)))),
            h('td', { class: 'word' }, { direct: 'direct', owners: 'owners', team: 'team', mention: 'mention', none: '—' }[r.ping], approx(r), sub(role.join(', '))),
            h('td', { class: 'word' }, h('span', { class: r.turn === 'changed' ? 'go' : null }, { new: 'not looked yet', changed: 'changed', author: 'waiting on author', done: 'approved earlier', own: 'own' }[r.turn]),
                r.turn === 'changed' && sub(since)),
            h('td', { class: 'word' }, h('span', { class: r.state === 'needs-approve' ? 'go' : null }, NAMES.state[r.state]),
                held.length ? h('span', { class: 'sub', title: held.join(', ') }, held.flatMap((b, j) => [j ? ', ' : '', b === 'ci-failing' ? h('span', { class: 'stop' }, 'tests failing') : b])) : null),
            h('td', { class: 'num' }, `${partial}${count(r.real_lines)} ${r.size}`,
                h('span', { class: 'sub' }, h('span', { class: 'plus' }, `+${count(r.additions)}`), ' ', h('span', { class: 'minus' }, `−${count(r.deletions)}`), ` ${count(r.files)}f`)),
            h('td', { class: 'num' }, span(r.waitDays), r.waitDays != null && approx(r)),
            h('td', { class: 'num' }, span(r.ageDays)),
            h('td', { class: 'num' }, span(r.updatedDays)));
    }));
    const empty = $('empty');
    empty.hidden = busy || failure || shown.length > 0 || !data;
    empty.textContent = rows.length ? 'No pull request passes the filters on the left.'
        : data?.total ? 'GitHub found pull requests, but none could be loaded.' : 'GitHub found no pull request for this query.';
}

// --- the detail shown while a row is hovered ---

function evidenceLine(e) {
    const on = e.at ? ` on ${day(e.at)}` : '';
    switch (e.kind) {
        case 'requested': return `a review was requested from ${view.user}${on}`;
        case 'team': return `a review was requested from team ${e.by}${on}`;
        case 'assigned': return `it was assigned to ${view.user}${on}`;
        case 'mention': return [`${e.by}${on}: `, h('q', null, e.text)];
        default: return e.text;
    }
}

function drawCard(r) {
    const dl = h('dl');
    const add = (term, ...lines) => {
        const kept = lines.flat().filter(Boolean);
        if (kept.length) dl.append(h('dt', null, term), h('dd', null, kept.map((l) => h('div', null, l))));
    };
    const guess = {
        direct: `a person asked for ${view.user}`,
        owners: `${view.user} was picked through the owners files: requested or assigned, an owner of touched files, and no person was seen writing @${view.user}`,
        team: `a team of ${view.user} was asked`,
        mention: `${view.user} is mentioned somewhere in the thread, but not in the part that was read`,
        none: `nothing on this pull request asks for ${view.user}`,
    }[r.ping];
    add('Ping', r.evidence.map(evidenceLine), `Estimate: ${guess}.`,
        r.history_partial && 'The thread is longer than what was read, so an older request or mention may be missing.');
    add('Role', r.owner.files.map((f) => [h('code', null, f.file), ` ${f.role === 'none' ? 'not named' : f.role === 'parent' ? 'named in a parent directory' : f.role}`,
        f.can_approve && f.role !== 'approver' ? ', can approve' : '', `, ${f.n} ${f.n === 1 ? 'file' : 'files'}, ${f.approvers} ${f.approvers === 1 ? 'approver' : 'approvers'}`]),
        !r.owner.files.length && 'no owners file covers the changed files');
    add('Whose move', `${NAMES.turn[r.turn]}: ${r.turn_why}`, r.waiting_since && `waiting since ${day(r.waiting_since)}`);
    const a = r.approval;
    add('State', `${NAMES.state[r.state]}${r.lgtm ? ', has lgtm' : ''}${r.approved ? ', is approved' : ''}`,
        a?.pending.length && ['still needs an approver: ', a.pending.map((p, i) => [i ? ', ' : '', h('code', null, p), a.mine_whole.includes(p) ? ` (${view.user} can approve)` : a.mine.includes(p) ? ` (${view.user} can approve some of its files)` : ''])],
        a?.approved_by.length && `approved by ${a.approved_by.join(', ')}`,
        a?.suggested.length && `the bot suggests ${a.suggested.join(', ')}`);
    add('Held up by', r.blockers.join(', '));
    add('Tests', r.ci.state === 'none' ? 'no results on the last commit' : `${NAMES.ci[r.ci.state]}, ${r.ci.total} checks${r.ci.partial ? ' (more checks exist than were read)' : ''}${r.ci.failing.length ? `; failing: ${r.ci.failing.slice(0, 6).join(', ')}${r.ci.failing.length > 6 ? ' …' : ''}` : ''}`);
    add('Size', `${r.files_partial ? 'at least ' : ''}${count(r.real_lines)} real lines (${r.size}) of +${count(r.additions)} −${count(r.deletions)} in ${count(r.files)} ${r.files === 1 ? 'file' : 'files'}`,
        r.excluded.length && `left out: ${r.excluded.map(([what, n]) => `${what} ${count(n)}`).join(', ')}`,
        r.files_partial && 'the file list was cut off, so lines in unlisted files count as real');
    add('Where', r.dirs.map(([dir, n]) => [h('code', null, dir), ` ${n}`]).flatMap((d, i) => (i ? [', ', d] : [d])));
    add('People', r.reviewers.map(([login, state]) => `${login} ${state.replace('_', ' ')}`).join(', '));
    add('Talk', `${r.comments} comments, ${r.threads_partial ? 'at least ' : ''}${r.threads_open} open review threads`);
    add('Labels', r.labels.map((l) => l.name).join(', '));
    add(`Score ${r.score}`, r.score_parts.map(([what, points]) => `${points > 0 ? '+' : '−'}${Math.abs(points)} ${what}`));
    return [h('h3', null, `#${r.number} ${r.title}`),
        h('p', { class: 'meta' }, `${r.author} (${NAMES.akind[r.author_kind] || r.author_kind}) into ${r.base}${r.milestone ? `, milestone ${r.milestone}` : ''}, opened ${day(r.created)}, updated ${span(r.updatedDays)} ago`),
        dl];
}

let cardTimer = 0;
let cardRow = -1;

function showCard(i) {
    const tr = $('rows').children[i];
    const r = shown[i];
    if (!tr || !r) return hideCard();
    const card = $('card');
    card.replaceChildren(...drawCard(r));
    card.hidden = false;
    cardRow = i;
    const box = tr.getBoundingClientRect();
    const below = box.bottom + card.offsetHeight + 8 <= innerHeight || box.top - card.offsetHeight - 6 < 0;
    card.style.top = `${scrollY + (below ? box.bottom + 3 : box.top - card.offsetHeight - 3)}px`;
    card.style.left = `${Math.max(8, Math.min(box.left + 70, innerWidth - card.offsetWidth - 16))}px`;
}

function hideCard() {
    clearTimeout(cardTimer);
    cardRow = -1;
    $('card').hidden = true;
}

// --- changes ---

function change(patch) {
    Object.assign(view, patch);
    writeAddress(false);
    draw();
}

function pick(group, value, leaveOut) {
    const picked = parseFilters(view.f);
    const entry = (picked[group] ??= { inc: new Set(), exc: new Set() });
    const [into, other] = leaveOut ? [entry.exc, entry.inc] : [entry.inc, entry.exc];
    if (entry.inc.has(value) || entry.exc.has(value)) {
        entry.inc.delete(value);
        entry.exc.delete(value);
    } else {
        other.delete(value);
        into.add(value);
    }
    change({ f: formatFilters(picked) });
}

// The ids used in this browser, offered under the user field: the token's login first, then the most recent.
function knownUsers() {
    let kept = [];
    try { kept = JSON.parse(localStorage.getItem('nudge.users')) || []; } catch { /* no storage, so only the defaults */ }
    const all = [cfg.login, cfg.user, ...(Array.isArray(kept) ? kept : [])];
    return [...new Set(all.filter((u) => typeof u === 'string' && u).map((u) => u.toLowerCase()))].slice(0, 14);
}

function drawUsers() {
    $('users').replaceChildren(...knownUsers().map((u) => h('option', { value: u })));
}

function rememberUser(login) {
    const rest = knownUsers().filter((u) => u !== login.toLowerCase());
    try { localStorage.setItem('nudge.users', JSON.stringify([login.toLowerCase(), ...rest].slice(0, 12))); } catch { /* not kept */ }
    drawUsers();
}

function switchUser(login) {
    view.q = expandMe(retarget(view.q, view.user, login), login);
    view.user = login;
    fillForm();
    writeAddress(true);
    search(false);
}

function loginAddress() {
    return `${cfg.login_url}?next=${encodeURIComponent(location.pathname + location.search)}`;
}

function copyAddress(e) {
    e.preventDefault();
    const done = () => { e.target.textContent = 'copied'; setTimeout(() => { e.target.textContent = 'copy link'; }, 1500); };
    if (navigator.clipboard) return navigator.clipboard.writeText(location.href).then(done);
    // The clipboard API needs https or localhost; this works over plain http on a LAN.
    const box = h('input', { value: location.href });
    document.body.append(box);
    box.select();
    document.execCommand('copy');
    box.remove();
    done();
}

async function search(refresh) {
    const seq = ++searchSeq;
    const rid = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('');
    const params = new URLSearchParams({ repo: view.repo, user: view.user, q: view.q, rid });
    if (refresh) params.set('refresh', '1');
    busy = { progress: null };
    failure = null;
    draw();
    const poll = setInterval(async () => {
        try {
            const progress = await (await fetch(`/api/progress?rid=${rid}`, { headers: FROM_PAGE })).json();
            if (busy && seq === searchSeq) { busy.progress = progress; drawStatus(); }
        } catch { /* the next tick tries again */ }
    }, 700);
    let next = { data: null, rows: [], failure: null };
    try {
        const response = await fetch(`/api/search?${params}`, { headers: FROM_PAGE });
        const body = await response.json();
        if (response.ok) next = { data: body, rows: body.rows.map((r) => prepare(r, body.now)), failure: null };
        else next.failure = { message: body.error || `nudge answered ${response.status}`, login: body.login };
    } catch (err) {
        next.failure = { message: `nudge did not answer: ${err.message}` };
    } finally {
        clearInterval(poll);
    }
    if (seq !== searchSeq) return;
    ({ data, rows, failure } = next);
    busy = null;
    selected = -1;
    if (data) {
        view.user = data.user;
        rememberUser(data.user);
        document.title = `${view.user}, ${view.repo} (nudge)`;
    }
    $('user').value = view.user;
    writeAddress(false);
    draw();
}

function fillForm() {
    $('repo').value = view.repo;
    $('user').value = view.user;
    $('q').value = view.q;
    $('filter').value = view.t;
}

function drawWho() {
    const who = $('who');
    if (cfg.auth === 'oauth' && !cfg.login) return who.replaceChildren(h('a', { href: loginAddress() }, 'Log in with GitHub'));
    // Whose queue is shown, and the way back to the login that nudge reads GitHub with.
    const other = cfg.login && view.user && view.user.toLowerCase() !== cfg.login.toLowerCase();
    const parts = [h('span', { class: 'shown' }, view.user || cfg.login)];
    if (other) parts.push(h('a', { href: '#', onclick: (e) => { e.preventDefault(); switchUser(cfg.login); } }, `back to ${cfg.login}`));
    if (cfg.auth !== 'oauth') return who.replaceChildren(...parts);
    who.replaceChildren(...parts, h('a', { href: '#', onclick: async (e) => { e.preventDefault(); await fetch('/auth/logout', { method: 'POST' }); location.reload(); } }, 'log out'));
}

async function start() {
    cfg = await (await fetch('/api/config')).json();
    $('repos').replaceChildren(...cfg.repos.map((r) => h('option', { value: r })));
    if (cfg.locked && !cfg.public_repos) $('repo').title = `This nudge serves only: ${cfg.repos.join(', ')}`;
    // A nudge that serves one repository shows its name and has no field for it.
    const one = cfg.locked && !cfg.public_repos && cfg.repos.length === 1;
    $('repo').hidden = one;
    if (one) document.querySelector('label[for=repo]').textContent = cfg.repos[0];
    Object.assign(view, readAddress());
    if (one) view.repo = cfg.repos[0];
    fillForm();
    drawUsers();
    if (cfg.auth === 'oauth' && !cfg.login) {
        failure = { message: cfg.problem || 'This nudge needs a GitHub login.', login: true };
        return draw();
    }
    search(false);
}

$('search').addEventListener('submit', (e) => {
    e.preventDefault();
    const user = $('user').value.trim() || view.user || cfg.user;
    // A new id in the user field moves the query to that id.
    const q = expandMe(retarget($('q').value.trim(), view.user, user), user);
    Object.assign(view, { repo: $('repo').value.trim() || cfg.repo, user, q });
    fillForm();
    writeAddress(true);
    search(false);
});
// Picking an id from the list switches at once; typed text waits for Enter.
$('user').addEventListener('input', (e) => {
    const picked = e.inputType === 'insertReplacementText' || e.inputType === undefined;
    if (picked && knownUsers().includes(e.target.value.trim().toLowerCase())) $('search').requestSubmit();
});
// A browser lists only the ids that match the text in the field, so the field is emptied while it is in use.
const showUsers = (e) => { if (e.target.value === view.user) { e.target.placeholder = view.user; e.target.value = ''; } };
$('user').addEventListener('focus', showUsers);
$('user').addEventListener('pointerdown', showUsers);
$('user').addEventListener('blur', (e) => { if (!e.target.value.trim()) e.target.value = view.user; });
$('filter').addEventListener('input', (e) => change({ t: e.target.value }));
$('stats-toggle').addEventListener('click', (e) => { e.preventDefault(); change({ stats: !view.stats }); });
$('to-filters').addEventListener('click', (e) => { e.preventDefault(); $('facets').scrollIntoView(); });
$('clear').addEventListener('click', (e) => { e.preventDefault(); $('filter').value = ''; change({ f: '', t: '' }); });
$('home').addEventListener('click', (e) => {
    e.preventDefault();
    Object.assign(view, { repo: cfg.repo, user: cfg.user, q: expandMe(cfg.query, cfg.user), sort: '-score', f: '', t: '', stats: false });
    fillForm();
    writeAddress(true);
    search(false);
});

addEventListener('popstate', () => {
    const before = [view.repo, view.user, view.q].join('\n');
    Object.assign(view, readAddress());
    fillForm();
    if ([view.repo, view.user, view.q].join('\n') !== before) search(false);
    else draw();
});

$('rows').addEventListener('mouseover', (e) => {
    const tr = e.target.closest('tr');
    const i = tr ? Number(tr.dataset.i) : -1;
    if (i === cardRow || i < 0) return;
    clearTimeout(cardTimer);
    cardTimer = setTimeout(() => showCard(i), cardRow < 0 ? 350 : 80);
});
$('rows').addEventListener('mouseleave', hideCard);
addEventListener('scroll', () => { if (selected < 0) hideCard(); }, { passive: true });

addEventListener('keydown', (e) => {
    const typing = ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName);
    if (e.key === 'Escape') { document.activeElement?.blur(); hideCard(); return; }
    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === '/') { e.preventDefault(); $('q').focus(); $('q').select(); return; }
    if (e.key === 'u') { e.preventDefault(); $('user').focus(); $('user').select(); return; }
    if (e.key === 'j' || e.key === 'k') {
        if (!shown.length) return;
        selected = Math.max(0, Math.min(shown.length - 1, selected + (e.key === 'j' ? 1 : -1)));
        for (const [i, tr] of [...$('rows').children].entries()) tr.classList.toggle('sel', i === selected);
        $('rows').children[selected].scrollIntoView({ block: 'nearest' });
        showCard(selected);
    } else if ((e.key === 'o' || e.key === 'Enter') && shown[selected]) {
        if (shown[selected].url.startsWith('https://github.com/')) window.open(shown[selected].url, '_blank', 'noopener');
    }
});

start();
