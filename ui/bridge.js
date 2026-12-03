// Мост интерфейса к ядру (Rust): тот же window.vpn, что и раньше, ответы {ok, data} / {ok:false, error}
(function () {
  const inv = window.__TAURI__.core.invoke;
  const call = (c, ...a) => inv('call', { c, a }).then(d => ({ ok: true, data: d === undefined ? null : d }), e => ({ ok: false, error: String(e && e.message || e) }));
  window.vpn = {
    session: () => call('session'), login: (e, p) => call('login', e, p), logout: () => call('logout'),
    register: (e, p, n) => call('register', e, p, n), forgot: (e) => call('forgot', e),
    tg: () => call('tg'), tgCancel: () => call('tgcancel'), webLogin: (p) => call('weblogin', p), me: () => call('me'),
    sub: () => call('sub'), connect: (o) => call('connect', o), disconnect: () => call('disconnect'), status: () => call('status'),
    servers: (o) => call('servers', o || {}), pingMany: (t) => call('pingmany', t), pick: (t) => call('pick', t),
    devices: () => call('devices'), delDevice: (h) => call('deldevice', h), resetDevices: () => call('resetdevices'),
    methods: () => call('methods'), topup: (o) => call('topup', o),
    renewOptions: () => call('renewoptions'), renew: (d) => call('renew', d),
    logs: () => call('logs'), clearLogs: () => call('clearlogs'), devicePrice: (n) => call('deviceprice', n), deviceBuy: (n) => call('devicebuy', n), diag: () => call('diag'),
    subs: () => call('subs'), setSub: (id) => call('setsub', id), setRpc: (e) => call('setrpc', e), rpcInfo: () => call('rpcinfo'),
    authOpts: () => call('authopts'), routeGet: () => call('routeget'), routeSet: (o) => call('routeset', o), pickExe: () => call('pickexe'), procs: () => call('procs'), icon: (p) => call('icon', p),
    modeGet: () => call('modeget'), modeSet: (m) => call('modeset', m),
    ksGet: () => call('ksget'), ksSet: (v) => call('ksset', v),
    autoGet: () => call('autoget'), autoSet: (o, m) => call('autoset', o, m),
    updInfo: () => call('updinfo'), updCheck: () => call('updcheck'), updInstall: () => call('updinstall'), chSet: c => call('chset', c),
    logsGet: () => call('logs'), logsClear: () => call('clearlogs'), netApps: () => call('netapps'),
    openCabinet: () => call('cabinet'),
  };
  window.VPN_OS = /linux/i.test(navigator.userAgent) && !/android/i.test(navigator.userAgent) ? 'Linux' : 'Windows';
})();
