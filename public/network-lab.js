// Interactive Network Lab (#how-it-works)
// Traces a live connection from this Mac (or an illustrative protocol example)
// across 7 engineering layers — from socket() syscalls to wire header bytes and NAT.

(() => {
  const view = document.querySelector('#how-it-works');
  if (!view) return;

  const EXAMPLE_FLOWS = {
    '__example_https__': {
      pid: 4812,
      process: 'Safari (example)',
      protocol: 'TCP',
      local: '192.168.1.42:54312',
      remote: '104.18.32.7:443',
      state: 'ESTABLISHED',
      exampleHost: 'tanya.engineer',
      example: true,
    },
    '__example_quic__': {
      pid: 5104,
      process: 'Chrome Helper (example)',
      protocol: 'UDP',
      local: '192.168.1.42:61204',
      remote: '142.250.186.14:443',
      state: 'Open',
      exampleHost: 'quic.example.net',
      example: true,
    },
  };

  const WELL_KNOWN_PORTS = {
    22: 'SSH',
    53: 'DNS',
    80: 'HTTP',
    123: 'NTP',
    443: 'HTTPS / TLS',
    853: 'DNS-over-TLS',
    5223: 'Apple Push (APNs)',
    5353: 'mDNS',
    41641: 'Tailscale / WireGuard',
  };

  const FLIGHT_STOPS = [
    { id: 'app', short: 'App', role: 'Departure', icon: '▣', status: 'observed', layer: 0 },
    { id: 'socket', short: 'Socket', role: 'OS handle', icon: '◉', status: 'observed', layer: 0 },
    { id: 'stack', short: 'TCP / IP', role: 'Transport', icon: '⇄', status: 'observed', layer: 2 },
    { id: 'interface', short: 'Interface', role: 'Link frame', icon: '⌁', status: 'route', layer: 4 },
    { id: 'gateway', short: 'Gateway', role: 'First hop', icon: '⌖', status: 'route', layer: 5 },
    { id: 'server', short: 'Server', role: 'Destination', icon: '▤', status: 'observed', layer: 3 },
  ];

  // Maps the active 7-layer step to the matching stop on the Flight Path ribbon.
  const LAYER_TO_STOP = [0, 1, 2, 5, 3, 4, 0];

  const LAYERS = [
    { id: 0, label: '1. Syscalls', scope: 'User space → Kernel' },
    { id: 1, label: '2. DNS', scope: 'Hostname → IP' },
    { id: 2, label: '3. Transport', scope: 'TCP / UDP' },
    { id: 3, label: '4. TLS 1.3', scope: 'Encryption boundary' },
    { id: 4, label: '5. Wire Bytes', scope: 'Encapsulation' },
    { id: 5, label: '6. NAT & Hops', scope: 'LAN → Internet' },
    { id: 6, label: '7. This App', scope: 'How Local Watch works' },
  ];

  const ARCH_NODES = [
    {
      id: 'lsof',
      title: 'lsof (macOS)',
      kind: 'Local · read-only',
      external: false,
      detail: 'Lists open TCP/UDP sockets owned by each PID on this Mac. Runs read-only without root privileges, so Apple-protected daemons may hide some sockets.',
    },
    {
      id: 'nettop',
      title: 'nettop (macOS)',
      kind: 'Local · read-only',
      external: false,
      detail: 'Reads live kernel byte and packet counters per process and per socket. Consecutive 3-second deltas produce the live send/receive rates.',
    },
    {
      id: 'rust',
      title: 'Rust Core (Axum)',
      kind: '127.0.0.1 only',
      external: false,
      detail: 'Joins lsof + nettop snapshots, enforces a Host header guard against DNS rebinding, requires Same-Origin on POST actions, and serves this UI from embedded bytes.',
    },
    {
      id: 'baseline',
      title: 'Baseline Learner',
      kind: 'Every 15 s · local disk',
      external: false,
      detail: 'Learns typical apps, destination groups, ports, and schedules for 24 hours. Stores only metadata in ~/Library/Application Support/LocalWatch/ — never payload.',
    },
    {
      id: 'tshark',
      title: 'TShark Capture',
      kind: 'Manual · headers only',
      external: false,
      detail: 'Off by default. Runs only for 5–30 seconds after confirmation, inspects selected packet headers in memory only, and never decrypts TLS traffic.',
    },
    {
      id: 'ollama',
      title: 'Local AI / DNS / whois',
      kind: 'Optional lookups',
      external: true,
      detail: 'AI explanations go only to Ollama on 127.0.0.1. Only optional Reverse DNS (to your resolver) and manual whois owner lookups ever query outside this Mac.',
    },
  ];

  const state = {
    selectedKey: '',
    layer: 0,
    wireSegment: 2, // default to TCP/UDP header
    archNode: 'rust',
    sampleText: 'GET / HTTP/2',
    route: null,
    routeForIp: '',
    flightSignature: '',
    timer: null,
  };

  function syncSelectedKeyGlobals() {
    window.selectedLabKey = state.selectedKey;
    window.selectedFlightKey = state.selectedKey;
  }

  function labEsc(v) {
    return String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function splitEndpoint(endpoint) {
    const text = String(endpoint || '').trim();
    if (!text) return { host: '', port: '', ipv6: false };
    if (text.startsWith('[')) {
      const end = text.indexOf(']');
      const host = end > 1 ? text.slice(1, end) : text.slice(1);
      const port = end > 0 && text[end + 1] === ':' ? text.slice(end + 2) : '';
      return { host, port, ipv6: true };
    }
    const idx = text.lastIndexOf(':');
    if (idx > 0 && text.indexOf(':') === idx) {
      return { host: text.slice(0, idx), port: text.slice(idx + 1), ipv6: false };
    }
    return { host: text, port: '', ipv6: text.includes(':') };
  }

  function portHex(portStr) {
    const n = Number(portStr);
    if (!Number.isFinite(n) || n < 0 || n > 65535) return '0x0000';
    return '0x' + n.toString(16).toUpperCase().padStart(4, '0');
  }

  function flowKeyOf(row) {
    return [row.pid, row.protocol, row.local, row.remote].join('|');
  }

  function pseudoCipherHex(text) {
    // Deterministic illustrative ciphertext bytes so the display updates smoothly as the user types.
    const bytes = Array.from(new TextEncoder().encode(text || ' '));
    const out = [];
    let h = 0x9e3779b1;
    for (let i = 0; i < Math.max(8, bytes.length + 4); i++) {
      h = Math.imul(h ^ (bytes[i % bytes.length] + i * 37), 0x85ebca6b) >>> 0;
      out.push(((h >>> 16) & 0xff).toString(16).toUpperCase().padStart(2, '0'));
    }
    return out.slice(0, 12);
  }

  function getActiveRow() {
    if (EXAMPLE_FLOWS[state.selectedKey]) return EXAMPLE_FLOWS[state.selectedKey];
    const rows = (typeof activeRows !== 'undefined' ? activeRows : []).filter((r) => r.remote && r.pid);
    const match = rows.find((r) => flowKeyOf(r) === state.selectedKey);
    if (match) {
      syncSelectedKeyGlobals();
      return match;
    }
    if (rows.length) {
      state.selectedKey = flowKeyOf(rows[0]);
      syncSelectedKeyGlobals();
      return rows[0];
    }
    state.selectedKey = '__example_https__';
    syncSelectedKeyGlobals();
    return EXAMPLE_FLOWS.__example_https__;
  }

  async function fetchRouteFor(ip, isExample) {
    if (!ip || isExample) {
      state.route = isExample ? { interface: 'en0', gateway: '192.168.1.1' } : null;
      state.routeForIp = ip;
      return;
    }
    if (state.routeForIp === ip) return;
    state.routeForIp = ip;
    state.route = null;
    try {
      const res = await fetch(`/api/route?ip=${encodeURIComponent(ip)}`, { cache: 'no-store' });
      if (res.ok) state.route = await res.json();
    } catch {
      /* route lookup is optional */
    }
    renderStage();
  }

  function buildShell() {
    view.innerHTML = `
      <div class="lab-header">
        <span class="eyebrow">Live flight path · byte-level walkthrough</span>
        <h2 id="how-it-works-heading">Connection Lab</h2>
        <p>Pick any live socket on this Mac to see its end-to-end flight path and walk through every layer — from the app’s system call down to header bytes, TLS encryption, and NAT.</p>
      </div>
      <div class="lab-toolbar">
        <div class="lab-picker">
          <label class="filter-label" for="lab-connection">Connection
            <select id="lab-connection"></select>
          </label>
          <span id="lab-source-badge" class="lab-badge">Observed live</span>
        </div>
        <div class="lab-controls">
          <button id="lab-prev" class="lab-btn" type="button">← Previous</button>
          <button id="lab-next" class="lab-btn" type="button">Next →</button>
          <button id="lab-play" class="lab-btn primary" type="button">▶ Play walkthrough</button>
        </div>
      </div>
      <div id="lab-strip" class="lab-strip"></div>
      <div class="lab-flight-wrap">
        <div id="lab-flight-graphic" class="flight-graphic" role="group" aria-label="Live connection flight path"></div>
        <div class="lab-flight-meta">
          <div class="flight-legend"><span><i class="legend-observed"></i>Observed on this Mac</span><span><i class="legend-route"></i>Route lookup</span><span><i class="legend-hidden"></i>Beyond local visibility</span></div>
          <span id="lab-route-note" class="lab-route-note">Click any stop along the path to jump to that layer.</span>
        </div>
      </div>
      <div id="lab-tabs" class="lab-tabs" role="tablist" aria-label="Networking layers"></div>
      <div class="lab-stage">
        <section class="lab-visual-card" aria-live="polite">
          <div class="lab-card-top">
            <span id="lab-card-kicker"></span>
            <span id="lab-card-scope" class="scope"></span>
          </div>
          <div id="lab-visual-body" class="lab-visual-body"></div>
        </section>
        <aside class="lab-explain-card" aria-live="polite">
          <h3 id="lab-explain-title"></h3>
          <p id="lab-explain-copy"></p>
          <div id="lab-explain-facts" class="lab-facts"></div>
          <div id="lab-explain-takeaway" class="lab-takeaway"></div>
        </aside>
      </div>
      <div class="lab-foot-row">
        <p class="lab-foot-note">Honesty boundary: process names, PIDs, endpoints, states, and first-hop routes come directly from macOS on this device. Header bytes and TLS ciphertext examples are protocol illustrations — this monitor never decrypts your traffic.</p>
        <div class="lab-foot-actions"><a class="lesson-action" href="#capture">Inspect packet headers with TShark <span aria-hidden="true">↗</span></a><a class="lesson-action" href="#map">Open network map <span aria-hidden="true">↗</span></a></div>
      </div>
    `;

    view.querySelector('#lab-connection').addEventListener('change', (e) => {
      state.selectedKey = e.target.value;
      state.routeForIp = '';
      state.flightSignature = '';
      syncSelectedKeyGlobals();
      renderAll();
    });
    view.querySelector('#lab-flight-graphic').addEventListener('click', (e) => {
      const btn = e.target.closest('.flight-node');
      if (!btn) return;
      stopPlay();
      const idx = Number(btn.dataset.stop);
      const stop = FLIGHT_STOPS[idx];
      if (stop) {
        state.layer = stop.layer;
        renderTabs();
        renderStage();
      }
    });
    view.querySelector('#lab-prev').addEventListener('click', () => {
      stopPlay();
      state.layer = (state.layer - 1 + LAYERS.length) % LAYERS.length;
      renderTabs();
      renderStage();
    });
    view.querySelector('#lab-next').addEventListener('click', () => {
      stopPlay();
      state.layer = (state.layer + 1) % LAYERS.length;
      renderTabs();
      renderStage();
    });
    view.querySelector('#lab-play').addEventListener('click', togglePlay);
  }

  function stopPlay() {
    if (state.timer) {
      clearInterval(state.timer);
      state.timer = null;
      const btn = view.querySelector('#lab-play');
      if (btn) btn.textContent = '▶ Play walkthrough';
    }
  }

  function togglePlay() {
    const btn = view.querySelector('#lab-play');
    if (state.timer) {
      stopPlay();
      return;
    }
    btn.textContent = 'Ⅱ Pause';
    state.timer = setInterval(() => {
      if (!view.classList.contains('active-view')) {
        stopPlay();
        return;
      }
      if (state.layer >= LAYERS.length - 1) {
        stopPlay();
        return;
      }
      state.layer += 1;
      renderTabs();
      renderStage();
    }, 3200);
  }

  function populateSelect() {
    const sel = view.querySelector('#lab-connection');
    if (!sel) return;
    const rows = (typeof activeRows !== 'undefined' ? activeRows : []).filter((r) => r.remote && r.pid);
    const current = getActiveRow();
    const opts = [];
    if (rows.length) {
      opts.push('<optgroup label="Live sockets on this Mac">');
      for (const r of rows.slice(0, 40)) {
        const k = flowKeyOf(r);
        opts.push(`<option value="${labEsc(k)}" ${k === state.selectedKey ? 'selected' : ''}>${labEsc(r.process)} (PID ${labEsc(r.pid)}) → ${labEsc(r.remote)} · ${labEsc(r.protocol || 'TCP')}</option>`);
      }
      opts.push('</optgroup>');
    }
    opts.push('<optgroup label="Illustrative protocol examples">');
    for (const [k, ex] of Object.entries(EXAMPLE_FLOWS)) {
      opts.push(`<option value="${labEsc(k)}" ${k === state.selectedKey ? 'selected' : ''}>${labEsc(ex.process)} → ${labEsc(ex.remote)} · ${labEsc(ex.protocol)}</option>`);
    }
    opts.push('</optgroup>');
    sel.innerHTML = opts.join('');

    const badge = view.querySelector('#lab-source-badge');
    if (current.example) {
      badge.textContent = 'Illustrative example';
      badge.classList.add('example');
    } else {
      badge.textContent = 'Observed live on this Mac';
      badge.classList.remove('example');
    }
  }

  function renderTabs() {
    const wrap = view.querySelector('#lab-tabs');
    if (!wrap) return;
    wrap.innerHTML = LAYERS.map(
      (l, i) => `<button type="button" role="tab" aria-selected="${i === state.layer}" class="lab-tab ${i === state.layer ? 'active' : ''}" data-layer="${i}"><b>0${i + 1}</b> ${labEsc(l.label.replace(/^\d+\.\s*/, ''))}</button>`,
    ).join('');
    wrap.querySelectorAll('.lab-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        stopPlay();
        state.layer = Number(btn.dataset.layer);
        renderTabs();
        renderStage();
      });
    });
  }

  function renderStage() {
    const row = getActiveRow();
    const local = splitEndpoint(row.local);
    const remote = splitEndpoint(row.remote);
    const proto = String(row.protocol || 'TCP').toUpperCase();
    const isTcp = proto.startsWith('TCP');
    const protoByte = isTcp ? '0x06' : '0x11';
    const service = WELL_KNOWN_PORTS[Number(remote.port)] || `Port ${remote.port || '?'}`;
    const hostName = row.exampleHost || (typeof destLabel === 'function' ? destLabel(remote.host) : remote.host);
    const iface = state.route?.interface || 'en0 (route lookup pending)';
    const gw = state.route?.gateway || 'router / next hop';
    const ipVer = remote.ipv6 ? 'IPv6' : 'IPv4';
    const ipHeaderLen = remote.ipv6 ? '40 B' : '20 B';
    const transHeaderLen = isTcp ? '20 B' : '8 B';

    // Integrated 6-stop Flight Path ribbon (reuses one socket + one /api/route lookup)
    const flightGraphic = view.querySelector('#lab-flight-graphic');
    const activeStop = LAYER_TO_STOP[state.layer] ?? 0;
    const flightSig = [flowKeyOf(row), row.process, row.state, state.route?.interface, state.route?.gateway, row.example ? '1' : '0'].join('|');
    if (flightGraphic && flightSig !== state.flightSignature) {
      const routeD = 'M64 106 C190 60 210 144 315 106 S420 68 520 106 625 144 725 106 835 68 930 106 1034 140 1118 98';
      const subLabels = [
        row.process || 'Process',
        `PID ${row.pid}`,
        `${proto} · ${row.state || 'Open'}`,
        state.route?.interface || 'Pending route',
        state.route?.gateway || 'First hop',
        hostName || row.remote || 'Endpoint',
      ];
      flightGraphic.innerHTML = `<div class="flight-canvas-scroll"><svg class="flight-canvas" viewBox="0 0 1180 205" role="img" aria-label="Flight path from ${labEsc(row.process)} through this Mac to ${labEsc(row.remote)}"><path class="flight-route-base" d="${routeD}"/><path class="flight-route-dash" d="${routeD}"/><path id="lab-flight-path" d="${routeD}" fill="none" stroke="transparent"/><g class="flight-plane"><path d="M28 0 14-3 7-13 3-13 6-2-13-2-21-8-24-8-19 0-24 8-21 8-13 2 6 2 3 13 7 13 14 3Z"/><animateMotion class="flight-motion" dur="9s" repeatCount="indefinite" rotate="auto"><mpath href="#lab-flight-path"/></animateMotion></g></svg><div class="flight-node-row">${FLIGHT_STOPS.map((s, i) => {
        const badgeText = row.example
          ? 'Example'
          : s.status === 'observed'
            ? 'Observed'
            : (i === 3 ? state.route?.interface : state.route?.gateway)
              ? 'Route lookup'
              : 'Not in snapshot';
        return `<button class="flight-node ${s.status}" type="button" data-stop="${i}" aria-pressed="${i === activeStop}"><span class="flight-node-icon" aria-hidden="true">${s.icon}</span><span class="flight-node-airport">${labEsc(s.role)}</span><strong>${labEsc(s.short)}</strong><small title="${labEsc(subLabels[i])}">${labEsc(subLabels[i])}</small><em>${labEsc(badgeText)}</em></button>`;
      }).join('')}</div></div>`;
      state.flightSignature = flightSig;
    }
    flightGraphic?.querySelectorAll('.flight-node').forEach((node) => {
      const selected = Number(node.dataset.stop) === activeStop;
      node.classList.toggle('selected', selected);
      node.setAttribute('aria-pressed', String(selected));
    });
    const routeNote = view.querySelector('#lab-route-note');
    if (routeNote) {
      routeNote.textContent = row.example
        ? 'Illustrative route — click any stop to jump to its layer.'
        : state.route
          ? `Route via ${state.route.interface || 'unknown interface'}${state.route.gateway ? ` → ${state.route.gateway}` : ''} · click any stop to jump to its layer.`
          : 'Click any stop to inspect that layer. Dotted path is explanatory.';
    }

    // Top 4-chip live summary
    view.querySelector('#lab-strip').innerHTML = `
      <div class="lab-chip"><span>Process &amp; PID</span><strong>${labEsc(row.process)} · ${labEsc(row.pid)}</strong></div>
      <div class="lab-chip"><span>Socket Endpoints</span><strong>${labEsc(row.local)} → ${labEsc(row.remote)}</strong></div>
      <div class="lab-chip"><span>Transport &amp; State</span><strong>${labEsc(proto)} (${protoByte}) · ${labEsc(row.state || 'Open')}</strong></div>
      <div class="lab-chip"><span>First Hop (${ipVer})</span><strong>${labEsc(iface)} → ${labEsc(gw)}</strong></div>
    `;

    const meta = LAYERS[state.layer];
    view.querySelector('#lab-card-kicker').textContent = `LAYER ${state.layer + 1} OF ${LAYERS.length} · ${meta.label.replace(/^\d+\.\s*/, '').toUpperCase()}`;
    view.querySelector('#lab-card-scope').textContent = meta.scope;

    const vis = view.querySelector('#lab-visual-body');
    const titleEl = view.querySelector('#lab-explain-title');
    const copyEl = view.querySelector('#lab-explain-copy');
    const factsEl = view.querySelector('#lab-explain-facts');
    const takeEl = view.querySelector('#lab-explain-takeaway');

    if (state.layer === 0) {
      titleEl.textContent = 'An app never touches Wi-Fi hardware directly';
      copyEl.textContent = `${row.process} runs in unprivileged User Space. To talk to ${remote.host}, it asks the macOS kernel for a socket file descriptor via system calls. The kernel owns the network buffers, ports, and NIC driver.`;
      vis.innerHTML = `
        <div class="lab-flow-row">
          <div class="lab-box highlight"><small>User space · Ring 3</small><strong>${labEsc(row.process)}</strong><code>PID ${labEsc(row.pid)}</code></div>
          <div class="lab-box boundary"><small>Privilege boundary</small><strong>POSIX Syscalls</strong><code>socket() · connect() · write()</code></div>
          <div class="lab-box"><small>XNU Kernel · Ring 0</small><strong>Socket Buffer</strong><code>fd → ${labEsc(local.host)}:${labEsc(local.port)}</code></div>
        </div>
        <div class="lab-syscall-list">
          <div class="lab-syscall"><span><span class="fn">socket</span>(${remote.ipv6 ? 'AF_INET6' : 'AF_INET'}, ${isTcp ? 'SOCK_STREAM' : 'SOCK_DGRAM'}, 0)</span><span class="ret">→ fd = 14</span></div>
          <div class="lab-syscall"><span><span class="fn">connect</span>(14, "${labEsc(remote.host)}", ${labEsc(remote.port || '443')})</span><span class="ret">→ ephemeral :${labEsc(local.port || '54312')}</span></div>
          <div class="lab-syscall"><span><span class="fn">write</span>(14, tls_record_bytes, len)</span><span class="ret">→ queued in kernel send buffer</span></div>
        </div>
      `;
      factsEl.innerHTML = `
        <div><span>Observed owner:</span> ${labEsc(row.process)} (PID ${labEsc(row.pid)})</div>
        <div><span>Socket type:</span> ${isTcp ? 'SOCK_STREAM (TCP byte stream)' : 'SOCK_DGRAM (UDP datagrams)'}</div>
        <div><span>Local ephemeral port:</span> :${labEsc(local.port || 'assigned by kernel')} (${portHex(local.port)})</div>
      `;
      takeEl.innerHTML = '<strong>Key insight:</strong> A socket is a kernel object referenced by an integer file descriptor — the exact same abstraction Unix uses for files and pipes.';
    } else if (state.layer === 1) {
      titleEl.textContent = 'Turning a human name into a routable IP';
      copyEl.textContent = `Before connect() can send a single packet, the app needs an IP address. On macOS, mDNSResponder checks its local cache first; on a miss, a recursive resolver walks the DNS hierarchy and caches the answer for its TTL.`;
      vis.innerHTML = `
        <div class="lab-flow-row">
          <div class="lab-box highlight"><small>Step 1 · App</small><strong>getaddrinfo()</strong><code>"${labEsc(hostName)}"</code></div>
          <div class="lab-box"><small>Step 2 · macOS</small><strong>mDNSResponder</strong><code>local cache check</code></div>
          <div class="lab-box"><small>Step 3 · UDP :53 / DoH</small><strong>Resolver → Root → TLD</strong><code>. → NS → Auth</code></div>
          <div class="lab-box highlight"><small>Step 4 · Answer</small><strong>${remote.ipv6 ? 'AAAA' : 'A'} Record</strong><code>${labEsc(remote.host)}</code></div>
        </div>
        <div class="lab-syscall-list">
          <div class="lab-syscall"><span><span class="fn">QUERY</span> ${labEsc(hostName)} IN ${remote.ipv6 ? 'AAAA' : 'A'}</span><span class="ret">dst port 53 (0x0035)</span></div>
          <div class="lab-syscall"><span><span class="fn">ANSWER</span> ${labEsc(remote.host)}</span><span class="ret">cached until TTL expires</span></div>
        </div>
      `;
      factsEl.innerHTML = `
        <div><span>Display name here:</span> ${labEsc(hostName)}</div>
        <div><span>Target IP (${ipVer}):</span> ${labEsc(remote.host)}</div>
        <div><span>Service port:</span> ${labEsc(remote.port || '?')} (${labEsc(service)})</div>
      `;
      takeEl.innerHTML = '<strong>Key insight:</strong> IP packets never carry domain names — only numeric IP addresses. That is why a DNS lookup (or cache hit) must happen before the socket connects.';
    } else if (state.layer === 2) {
      if (isTcp) {
        const st = String(row.state || 'ESTABLISHED').toUpperCase();
        titleEl.textContent = 'TCP reliability: handshake, sequence numbers & state';
        copyEl.textContent = `TCP turns an unreliable packet network into an ordered byte stream. Both sides exchange initial sequence numbers in a 3-way handshake, acknowledge every byte received, and retransmit anything dropped along the way.`;
        vis.innerHTML = `
          <div class="lab-seq">
            <div class="lab-seq-row ${st === 'SYN_SENT' ? 'current' : ''}"><span>This Mac :${labEsc(local.port)}</span><span class="lab-seq-mid">─── SYN (seq = x) ───▶<small>1. Client asks to open stream</small></span><span>:${labEsc(remote.port)} Server</span></div>
            <div class="lab-seq-row"><span>This Mac</span><span class="lab-seq-mid">◀── SYN + ACK (ack = x+1, seq = y) ──<small>2. Server agrees &amp; picks seq</small></span><span>Server</span></div>
            <div class="lab-seq-row"><span>This Mac</span><span class="lab-seq-mid">─── ACK (ack = y+1) ───▶<small>3. Handshake complete</small></span><span>Server</span></div>
            <div class="lab-seq-row ${st === 'ESTABLISHED' || st === 'OPEN' ? 'current' : ''}"><span>This Mac</span><span class="lab-seq-mid">◀══ PSH + ACK (encrypted bytes) ══▶<small>Active state: ${labEsc(st)}</small></span><span>Server</span></div>
            <div class="lab-seq-row ${['CLOSE_WAIT', 'TIME_WAIT', 'FIN_WAIT_1', 'FIN_WAIT_2', 'LAST_ACK'].includes(st) ? 'current' : ''}"><span>This Mac</span><span class="lab-seq-mid">─── FIN / ACK (or RST) ───▶<small>Polite teardown or immediate reset</small></span><span>Server</span></div>
          </div>
        `;
        factsEl.innerHTML = `
          <div><span>Observed TCP state:</span> ${labEsc(st)}</div>
          <div><span>4-tuple identity:</span> ${labEsc(local.host)}:${labEsc(local.port)} ↔ ${labEsc(remote.host)}:${labEsc(remote.port)}</div>
          <div><span>Port hex values:</span> ${portHex(local.port)} → ${portHex(remote.port)} (${labEsc(service)})</div>
        `;
        takeEl.innerHTML = '<strong>Key insight:</strong> Two apps on your Mac can talk to the exact same remote IP:443 simultaneously because each connection gets a unique local ephemeral port.';
      } else {
        titleEl.textContent = 'UDP datagrams & modern QUIC (HTTP/3)';
        copyEl.textContent = `This socket uses UDP (protocol byte 0x11). UDP adds only an 8-byte header (ports, length, checksum) — no handshake, no ordering, no retries. Modern browsers often run QUIC (HTTP/3) inside UDP to get faster handshakes and avoid TCP head-of-line blocking.`;
        vis.innerHTML = `
          <div class="lab-flow-row">
            <div class="lab-box highlight"><small>UDP Header · 8 B</small><strong>Stateless Datagram</strong><code>:${labEsc(local.port)} → :${labEsc(remote.port)}</code></div>
            <div class="lab-box"><small>If port 443</small><strong>Often QUIC / HTTP/3</strong><code>TLS 1.3 + streams in user space</code></div>
            <div class="lab-box"><small>If port 53 / 5353</small><strong>DNS / mDNS</strong><code>1 packet ask, 1 packet answer</code></div>
          </div>
        `;
        factsEl.innerHTML = `
          <div><span>Observed transport:</span> UDP (IP protocol byte 0x11)</div>
          <div><span>Endpoints:</span> ${labEsc(row.local)} → ${labEsc(row.remote)}</div>
          <div><span>Service hint:</span> ${labEsc(service)}</div>
        `;
        takeEl.innerHTML = '<strong>Key insight:</strong> UDP gives apps full control over timing and reliability — essential for DNS, video calls, WireGuard/Tailscale, and QUIC.';
      }
    } else if (state.layer === 3) {
      titleEl.textContent = 'The TLS 1.3 boundary: what stays visible vs sealed';
      copyEl.textContent = `Encryption does not hide everything. Routers still need IP addresses to deliver packets, and your OS still sees ports and timing. TLS 1.3 seals the application payload using ephemeral Diffie-Hellman (ECDHE) keys negotiated in 1 round trip.`;
      const utf8Bytes = Array.from(new TextEncoder().encode(state.sampleText || ' '));
      const cipherBytes = pseudoCipherHex(state.sampleText);
      vis.innerHTML = `
        <div class="lab-split">
          <div class="lab-split-col">
            <h4>Visible on the wire (metadata)</h4>
            <ul>
              <li>Source &amp; destination IPs (${labEsc(remote.host)})</li>
              <li>Source &amp; destination ports (:${labEsc(local.port)} → :${labEsc(remote.port)})</li>
              <li>Packet sizes &amp; exact timestamps</li>
              <li>TLS SNI hostname (unless Encrypted Client Hello is active)</li>
            </ul>
          </div>
          <div class="lab-split-col sealed">
            <h4>Sealed by TLS 1.3 (unreadable)</h4>
            <ul>
              <li>Exact URL path &amp; query parameters</li>
              <li>HTTP headers, cookies, auth tokens</li>
              <li>Request &amp; response bodies (HTML, JSON, files)</li>
              <li>Unreadable to Wi-Fi, ISP, and TShark</li>
            </ul>
          </div>
        </div>
        <div class="lab-encoder">
          <div class="lab-encoder-row">
            <label for="lab-plain-input">Try typing illustrative app text:</label>
            <input id="lab-plain-input" type="text" maxlength="24" value="${labEsc(state.sampleText)}" />
          </div>
          <div class="lab-encoder-row"><span>1. UTF-8 hex bytes:</span><div class="lab-hex-out">${utf8Bytes.slice(0, 12).map((b) => `<span class="lab-hex-pill">${b.toString(16).toUpperCase().padStart(2, '0')}</span>`).join('')}</div></div>
          <div class="lab-encoder-row"><span>2. Sealed TLS record (illustrative):</span><div class="lab-hex-out">${cipherBytes.map((b) => `<span class="lab-hex-pill cipher">${b}</span>`).join('')}</div></div>
        </div>
      `;
      vis.querySelector('#lab-plain-input').addEventListener('input', (e) => {
        state.sampleText = e.target.value;
        const pos = e.target.selectionStart;
        renderStage();
        const inp = view.querySelector('#lab-plain-input');
        if (inp) { inp.focus(); inp.setSelectionRange(pos, pos); }
      });
      factsEl.innerHTML = `
        <div><span>Key exchange:</span> X25519 / ECDHE (forward secrecy)</div>
        <div><span>AEAD cipher:</span> AES-256-GCM or ChaCha20-Poly1305</div>
        <div><span>TLS Record header:</span> 0x17 (Application Data) + 0x03 0x03 + 2-byte length</div>
      `;
      takeEl.innerHTML = '<strong>Key insight:</strong> Privacy is layered: TLS protects <em>what</em> you say, while network metadata (<em>who</em> you talk to and <em>when</em>) remains visible to intermediaries.';
    } else if (state.layer === 4) {
      titleEl.textContent = 'Packet encapsulation: click each header on the wire';
      copyEl.textContent = `Every layer prepends its own fixed-format header bytes to the layer inside it. A single Ethernet/Wi-Fi frame carries up to ~1,500 bytes (MTU). Click any header below to inspect its exact byte fields for this connection.`;
      const segments = [
        {
          layer: 'L2 · Link',
          name: 'Ethernet / Wi-Fi',
          size: '14 bytes',
          summary: 'Rewritten at every single router hop. Carries hardware MAC addresses for the local link only (this Mac → your router).',
          fields: [
            ['Dst MAC (6 B)', `Gateway (${gw})`],
            ['Src MAC (6 B)', `This Mac (${iface})`],
            ['EtherType (2 B)', remote.ipv6 ? '0x86DD (IPv6)' : '0x0800 (IPv4)'],
          ],
        },
        {
          layer: `L3 · Network`,
          name: `${ipVer} Header`,
          size: ipHeaderLen,
          summary: 'End-to-end routing envelope. Routers inspect the destination IP and decrement TTL/Hop Limit by 1 at every hop so packets cannot loop forever.',
          fields: [
            ['Version / IHL', remote.ipv6 ? '0x60 (IPv6)' : '0x45 (IPv4, 20 B)'],
            ['TTL / Hop Limit', '64 (0x40 on macOS)'],
            ['Protocol (1 B)', `${protoByte} (${proto})`],
            ['Src → Dst IP', `${local.host} → ${remote.host}`],
          ],
        },
        {
          layer: 'L4 · Transport',
          name: `${proto} Header`,
          size: transHeaderLen,
          summary: isTcp
            ? 'Directs bytes to the right process via 16-bit port numbers, tracks stream order with 32-bit sequence/ACK numbers, and controls flow with window size.'
            : 'Minimal 8-byte wrapper: source port, destination port, datagram length, and checksum.',
          fields: isTcp
            ? [
                ['Src Port (2 B)', `${local.port} (${portHex(local.port)})`],
                ['Dst Port (2 B)', `${remote.port} (${portHex(remote.port)})`],
                ['Seq / Ack (8 B)', '32-bit byte counters'],
                ['Flags (1 B)', 'SYN / ACK / PSH / FIN / RST'],
              ]
            : [
                ['Src Port (2 B)', `${local.port} (${portHex(local.port)})`],
                ['Dst Port (2 B)', `${remote.port} (${portHex(remote.port)})`],
                ['Length (2 B)', 'Header + payload bytes'],
                ['Checksum (2 B)', 'Integrity check'],
              ],
        },
        {
          layer: 'L7 · App',
          name: 'TLS / Payload',
          size: 'up to ~1440 B',
          summary: 'The encrypted application record (HTTP/2 frames, API JSON, etc.) split to fit inside the path MTU without IP fragmentation.',
          fields: [
            ['Content Type', '0x17 (App Data)'],
            ['Service', service],
            ['Payload visibility', 'Sealed (encrypted)'],
          ],
        },
      ];
      const activeSeg = segments[state.wireSegment] || segments[2];
      vis.innerHTML = `
        <div class="lab-wire-bar">
          ${segments.map((s, i) => `<button type="button" class="lab-wire-seg ${i === state.wireSegment ? 'active' : ''}" data-seg="${i}"><small>${labEsc(s.layer)}</small><strong>${labEsc(s.name)}</strong><span>${labEsc(s.size)}</span></button>`).join('')}
        </div>
        <div class="lab-wire-detail">
          <div><strong>${labEsc(activeSeg.layer)} · ${labEsc(activeSeg.name)} (${labEsc(activeSeg.size)})</strong> — ${labEsc(activeSeg.summary)}</div>
          <div class="lab-wire-fields">
            ${activeSeg.fields.map(([k, v]) => `<div><span>${labEsc(k)}</span>${labEsc(v)}</div>`).join('')}
          </div>
        </div>
      `;
      vis.querySelectorAll('.lab-wire-seg').forEach((btn) => {
        btn.addEventListener('click', () => {
          state.wireSegment = Number(btn.dataset.seg);
          renderStage();
        });
      });
      factsEl.innerHTML = `
        <div><span>Total header overhead:</span> ${remote.ipv6 ? (isTcp ? '74 B' : '62 B') : (isTcp ? '54 B' : '42 B')} (L2 + L3 + L4)</div>
        <div><span>Typical Ethernet MTU:</span> 1,500 bytes (max L3 packet size)</div>
        <div><span>Wire order:</span> Network byte order (Big-Endian)</div>
      `;
      takeEl.innerHTML = '<strong>Key insight:</strong> Think of Russian nesting dolls: each router peels off L2 (MAC), reads L3 (IP) to pick the next hop, and wraps a brand-new L2 frame for the next link.';
    } else if (state.layer === 5) {
      titleEl.textContent = 'Interface, NAT & where your Mac’s visibility ends';
      copyEl.textContent = `Your Mac knows its own interface (${iface}) and the next hop (${gw}). When the packet hits a home router, NAT rewrites your private LAN address (${local.host}) to your router’s public IP. Everything beyond the first hop is invisible to a local socket snapshot.`;
      vis.innerHTML = `
        <div class="lab-flow-row">
          <div class="lab-box highlight"><small>1. This Mac · Observed</small><strong>${labEsc(iface)}</strong><code>${labEsc(local.host)}:${labEsc(local.port)}</code></div>
          <div class="lab-box highlight"><small>2. First Hop · Route lookup</small><strong>Router / NAT</strong><code>${labEsc(gw)}</code></div>
          <div class="lab-box boundary"><small>3. Beyond local view</small><strong>ISP &amp; Transit ASNs</strong><code>not visible in lsof/nettop</code></div>
          <div class="lab-box"><small>4. Destination · Observed</small><strong>${labEsc(hostName)}</strong><code>${labEsc(remote.host)}:${labEsc(remote.port)}</code></div>
        </div>
        <div class="lab-syscall-list">
          <div class="lab-syscall"><span><span class="fn">LAN</span> ${labEsc(local.host)}:${labEsc(local.port)} → ${labEsc(remote.host)}:${labEsc(remote.port)}</span><span class="ret">private RFC 1918 IP</span></div>
          <div class="lab-syscall"><span><span class="fn">NAT</span> public_wan_ip:mapped_port → ${labEsc(remote.host)}:${labEsc(remote.port)}</span><span class="ret">rewritten at gateway</span></div>
        </div>
      `;
      factsEl.innerHTML = `
        <div><span>Selected interface:</span> ${labEsc(iface)}</div>
        <div><span>Next-hop gateway:</span> ${labEsc(gw)}</div>
        <div><span>Honesty boundary:</span> macOS route lookup shows hop #1 only — never fake intermediate routers.</div>
      `;
      takeEl.innerHTML = '<strong>Key insight:</strong> NAT is why your Mac’s local IP (like 192.168.x.x) never appears on the public internet — your router keeps a live translation table mapping public ports back to your laptop.';
    } else {
      titleEl.textContent = 'Inside Local Network Watcher: strict local boundaries';
      copyEl.textContent = `This tool is a single Rust binary listening strictly on 127.0.0.1. It combines read-only macOS telemetry with an explicit security boundary so your connection history and packet headers stay on your machine. Click any component to inspect it.`;
      const activeNode = ARCH_NODES.find((n) => n.id === state.archNode) || ARCH_NODES[2];
      vis.innerHTML = `
        <div class="lab-arch-grid">
          ${ARCH_NODES.map((n) => `<button type="button" class="lab-arch-node ${n.external ? 'external' : ''} ${n.id === state.archNode ? 'active' : ''}" data-node="${n.id}"><small>${labEsc(n.kind)}</small><strong>${labEsc(n.title)}</strong></button>`).join('')}
        </div>
        <div class="lab-wire-detail">
          <div><strong>${labEsc(activeNode.title)}</strong> (${labEsc(activeNode.kind)})</div>
          <div>${labEsc(activeNode.detail)}</div>
        </div>
      `;
      vis.querySelectorAll('.lab-arch-node').forEach((btn) => {
        btn.addEventListener('click', () => {
          state.archNode = btn.dataset.node;
          renderStage();
        });
      });
      factsEl.innerHTML = `
        <div><span>Bind address:</span> 127.0.0.1 only (unreachable from LAN)</div>
        <div><span>Defenses:</span> Host header DNS-rebinding guard + Same-Origin POST checks</div>
        <div><span>Capture mode:</span> Manual 5–30 s TShark headers in RAM only</div>
      `;
      takeEl.innerHTML = '<strong>Key insight:</strong> Good observability tools respect trust boundaries too — passive read-only telemetry by default, explicit confirmation before capture or process signals.';
    }
  }

  function renderAll() {
    populateSelect();
    renderTabs();
    const row = getActiveRow();
    const remote = splitEndpoint(row.remote);
    renderStage();
    fetchRouteFor(remote.host, Boolean(row.example));
  }

  // Deep-link hook from Activity inspector or Map
  document.addEventListener('click', (e) => {
    const link = e.target.closest('[data-lab-key]');
    if (!link) return;
    state.selectedKey = link.dataset.labKey || '';
    state.routeForIp = '';
    state.flightSignature = '';
    syncSelectedKeyGlobals();
    setTimeout(renderAll, 0);
  });

  window.addEventListener('lw:view-changed', (e) => {
    if (e.detail?.view === '#how-it-works') renderAll();
    else stopPlay();
  });

  window.addEventListener('lw:snapshot', () => {
    if (!view.classList.contains('active-view')) return;
    populateSelect();
    renderStage();
  });

  window.addEventListener('keydown', (e) => {
    if (!view.classList.contains('active-view')) return;
    if (e.target && ['INPUT', 'SELECT', 'TEXTAREA'].includes(e.target.tagName)) return;
    if (e.key === 'ArrowRight') {
      stopPlay();
      state.layer = (state.layer + 1) % LAYERS.length;
      renderTabs();
      renderStage();
    } else if (e.key === 'ArrowLeft') {
      stopPlay();
      state.layer = (state.layer - 1 + LAYERS.length) % LAYERS.length;
      renderTabs();
      renderStage();
    }
  });

  buildShell();
  renderAll();
})();
