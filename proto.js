/* GLD Small BLE protocol — reverse-engineered from RILEVA TE 1.2.1 (gasdetector.configurationtool.carel)
 *
 * Transport : BLE GATT service 0xA002, write char 0xC304, notify char 0xC306
 * Framing   : plain Modbus RTU (slave address 1, CRC-16/MODBUS appended low byte first)
 *             one request -> one reply notification; requests are always quantity 1
 * Functions : 01 read coil, 02 read discrete, 03 read holding, 04 read input,
 *             05 write single coil (ON = FF00), 06 write single register
 * Unlock    : write 2222 to holding register 205 after connecting (the app waits 2 s first)
 * Registers : addressed exactly as numbered in the manual (101 = concentration), big-endian
 */
(function (root) {
  'use strict';

  const UUID = {
    service: '0000a002-0000-1000-8000-00805f9b34fb',
    write:   '0000c304-0000-1000-8000-00805f9b34fb',
    notify:  '0000c306-0000-1000-8000-00805f9b34fb'
  };
  const PASSWORD = 2222;

  const FN = { RC: 1, RD: 2, RH: 3, RI: 4, WC: 5, WH: 6 };

  // Register map (manual +0300047IE section 3.9, plus registers only found in the app)
  const REG = {
    CONC: 101, STATUS: 102, RANGE: 103, DAYS_ONLINE: 105, FW: 107, SN: [109, 110, 111, 112],
    HW: 113, SENSOR_TYPE: 114, UNITS: 115, AO_PCT: 116, GAS_GROUP: 117, DAYS_SINCE_SERVICE: 118,
    MAX_DAYS_ONLINE: 119, MAX_DAYS_TO_SERVICE: 120,
    ALARM: 200, DELAY: 201, WARNING: 203, AO_TYPE: 204, PASSCODE: 205, GAS_TYPE: 206,
    F_PREALARM: 300, F_FAULT: 302, F_RED: 303, F_GREEN: 304, F_YELLOW: 305, F_PREWARN: 307,
    F_WARN: 308, F_ALARM: 309, F_BT: 310, F_EXPIRED: 311, F_UNLOCKED: 312,
    C_SERVICE_DUE: 401, C_ACK: 402, C_FAILSAFE: 403, C_RELAY_WF: 404, C_ACK_WARN_MODE: 405,
    C_ACK_ALARM_MODE: 406, C_ZERO: 407, C_SPAN: 408, C_FACTORY: 409,
    TEMPERATURE: 503, SENSOR_SN: [506, 507, 508, 509],
    MB_ADDR: 600, MB_BAUD: 601, MB_PARITY: 602, MB_STOP: 603, AO_TEST: 605, SPAN_CONC: 655,
    T_RELAY_WARN: 800, T_RELAY_ALARM: 801, T_LED_RED: 803, T_LED_GREEN: 804, T_LED_YELLOW: 805,
    TEST_MODE: 820
  };

  const STATUS_BITS = [
    [0, 'No contact with the sensor module (ICM)'],
    [1, 'Sensor module reports no contact with the sensing element'],
    [4, 'Sensor over range'],
    [5, 'Sensor under range (reading below zero)']
  ];

  const MB_EXC = { 1: 'illegal function', 2: 'illegal data address', 3: 'illegal data value', 4: 'device failure', 6: 'device busy' };

  function crc16(bytes) {
    let c = 0xffff;
    for (const b of bytes) {
      c ^= b & 0xff;
      for (let i = 0; i < 8; i++) c = (c & 1) ? (c >>> 1) ^ 0xa001 : c >>> 1;
    }
    return c & 0xffff;
  }

  function buildFrame(addr, fn, reg, val) {
    const v = (fn === FN.WC) ? (val ? 0xff00 : 0) : (val & 0xffff);
    const f = [addr & 0xff, fn, (reg >> 8) & 0xff, reg & 0xff, (v >> 8) & 0xff, v & 0xff];
    const c = crc16(f);
    f.push(c & 0xff, (c >> 8) & 0xff);
    return Uint8Array.from(f);
  }

  // Bytes a complete reply needs, or 0 if not yet known / -1 if garbage
  function replyLength(b) {
    if (b.length < 2) return 0;
    const fn = b[1];
    if (fn & 0x80) return 5;
    if (fn >= 1 && fn <= 4) return b.length < 3 ? 0 : 3 + b[2] + 2;
    if (fn === 5 || fn === 6) return 8;
    return -1;
  }

  function parseReply(f) {
    const crcOk = crc16(f.slice(0, -2)) === (f[f.length - 2] | (f[f.length - 1] << 8));
    const fn = f[1];
    if (fn & 0x80) return { fn: fn & 0x7f, exception: f[2], crcOk };
    if (fn === 1 || fn === 2) return { fn, value: f[3] ? 1 : 0, raw: f[3], crcOk };
    if (fn === 3 || fn === 4) {
      const u = (f[3] << 8) | f[4];
      return { fn, value: u, signed: u > 32767 ? u - 65536 : u, crcOk };
    }
    return { fn, reg: (f[2] << 8) | f[3], value: (f[4] << 8) | f[5], crcOk };
  }

  const hex = (a) => Array.from(a, (x) => x.toString(16).padStart(2, '0')).join(' ');

  class ModbusError extends Error {
    constructor(code, fn, reg) {
      super(`Modbus exception ${code} (${MB_EXC[code] || 'unknown'}) on fn ${fn} reg ${reg}`);
      this.code = code;
    }
  }

  /* Serialised request/response bus over any transport with send(Uint8Array) */
  class Bus {
    constructor(transport, opts = {}) {
      this.t = transport;
      this.addr = opts.addr ?? 1;
      this.timeout = opts.timeout ?? 4000;
      this.retries = opts.retries ?? 1;
      this.log = opts.log || (() => {});
      this.buf = [];
      this.pending = null;
      this.chain = Promise.resolve();
      transport.onData = (bytes) => this.feed(bytes);
    }
    feed(bytes) {
      this.log('rx', bytes);
      this.buf.push(...bytes);
      const need = replyLength(this.buf);
      if (need < 0) { this.buf = []; return; }
      if (!need || this.buf.length < need) return;
      const f = Uint8Array.from(this.buf.slice(0, need));
      this.buf = [];
      const r = parseReply(f);
      if (!r.crcOk) this.log('warn', `CRC mismatch on reply ${hex(f)} (accepted, as the official app does)`);
      const p = this.pending;
      if (!p || r.fn !== p.fn) return;
      this.pending = null;
      clearTimeout(p.timer);
      if (r.exception !== undefined) p.reject(new ModbusError(r.exception, p.fn, p.reg));
      else p.resolve(r);
    }
    _once(fn, reg, val) {
      return new Promise((resolve, reject) => {
        const frame = buildFrame(this.addr, fn, reg, val);
        this.buf = [];
        const timer = setTimeout(() => {
          if (this.pending && this.pending.timer === timer) this.pending = null;
          reject(new Error(`No reply (fn ${fn} reg ${reg})`));
        }, this.timeout);
        this.pending = { fn, reg, resolve, reject, timer };
        this.log('tx', frame);
        Promise.resolve(this.t.send(frame)).catch((e) => {
          clearTimeout(timer); this.pending = null; reject(e);
        });
      });
    }
    request(fn, reg, val = 1) {
      const run = async () => {
        let err;
        for (let i = 0; i <= this.retries; i++) {
          try { return await this._once(fn, reg, val); }
          catch (e) { err = e; if (e instanceof ModbusError || this.t.closed) break; }
        }
        throw err;
      };
      const p = this.chain.then(run, run);
      this.chain = p.catch(() => {});
      return p;
    }
    readInput(reg)   { return this.request(FN.RI, reg, 1); }
    readHolding(reg) { return this.request(FN.RH, reg, 1); }
    readCoil(reg)    { return this.request(FN.RC, reg, 1); }
    readDiscrete(reg){ return this.request(FN.RD, reg, 1); }
    writeReg(reg, v) { return this.request(FN.WH, reg, v); }
    writeCoil(reg, on) { return this.request(FN.WC, reg, on ? 1 : 0); }
    unlock() { return this.writeReg(REG.PASSCODE, PASSWORD); }
  }

  /* Serial numbers, following the app's two formats */
  function formatSerial(r, fmt, isSensor) {
    if (!r || r.length !== 4 || r.some((x) => x == null)) return null;
    const ch = String.fromCharCode(r[0]);
    const chSafe = /[A-Za-z0-9]/.test(ch) ? ch : '_';
    const sn2 = String(r[1]).replace(/^0+/, '');
    if (fmt === '$sn1$sn2$sn3' && isSensor) return ch + sn2 + r[2];
    return String(r[3]) + String(r[1]) + chSafe + String(r[2]).padStart(4, '0');
  }

  /* ---------- Simulated detector for demo / testing ---------- */
  class DemoDevice {
    constructor(scenario = 'fault') {
      this.closed = false;
      this.onData = null;
      this.ir = { 101: 0, 102: 0, 103: 1000, 105: 182, 107: 0x0205, 109: 83, 110: 2412, 111: 37, 112: 26,
        113: 0x0102, 114: 13, 115: 0, 116: 0, 117: 2, 118: 182, 119: 1825, 120: 365, 503: 31,
        506: 83, 507: 2411, 508: 912, 509: 26 };
      this.hr = { 200: 500, 201: 0, 203: 150, 204: 2, 205: 0, 206: 2, 600: 1, 601: 19200, 602: 78, 603: 2, 605: 0, 655: 0 };
      this.co = { 401: 0, 402: 0, 403: 0, 404: 0, 405: 0, 406: 1, 407: 0, 408: 0, 409: 0, 800: 0, 801: 0, 803: 0, 804: 0, 805: 0, 820: 0 };
      this.fl = { 300: 0, 302: 0, 303: 0, 304: 1, 305: 0, 307: 0, 308: 0, 309: 0, 310: 1, 311: 0, 312: 0 };
      this.t0 = Date.now();
      this.setScenario(scenario);
    }
    setScenario(s) {
      this.scenario = s;
      Object.assign(this.fl, { 302: 0, 303: 0, 304: 1, 305: 0, 311: 0 });
      this.ir[102] = 0; this.co[401] = 0;
      if (s === 'fault') { this.ir[102] = 2; Object.assign(this.fl, { 302: 1, 303: 1, 304: 0, 305: 1 }); }
      if (s === 'drift') { this.co[401] = 1; }
    }
    tick() {
      const t = (Date.now() - this.t0) / 1000;
      let c;
      if (this.scenario === 'fault') c = 20;
      else if (this.scenario === 'drift') c = Math.round(19 + 2 * Math.sin(t / 7));
      else if (this.scenario === 'leak') c = Math.round(Math.min(900, 40 + t * 9));
      else c = Math.round(2 + 2 * Math.sin(t / 5));
      if (this.zeroed && this.scenario === 'drift') c = Math.round(1 + Math.sin(t / 5));
      if (this.co[820]) c = this.ir[101];
      this.ir[101] = c & 0xffff;
      const warn = c >= this.hr[203], alarm = c >= this.hr[200];
      if (this.scenario !== 'fault' && !this.co[820]) {
        Object.assign(this.fl, { 300: +alarm, 307: +warn, 308: +warn, 309: +alarm, 305: +warn, 303: +alarm });
      }
      const span = this.ir[103] || 1000;
      this.ir[116] = this.co[820] ? this.hr[605] : Math.max(0, Math.min(100, Math.round((c / span) * 100)));
    }
    async send(frame) {
      if (this.closed) throw new Error('closed');
      await new Promise((r) => setTimeout(r, 25 + Math.random() * 40));
      this.tick();
      const fn = frame[1], reg = (frame[2] << 8) | frame[3], val = (frame[4] << 8) | frame[5];
      const reply = (bytes) => {
        const c = crc16(bytes);
        const out = Uint8Array.from([...bytes, c & 0xff, c >> 8]);
        // split into two notifications sometimes, to exercise reassembly
        if (out.length > 6 && Math.random() < 0.2) { this.onData(out.slice(0, 4)); setTimeout(() => this.onData(out.slice(4)), 5); }
        else this.onData(out);
      };
      const exc = (code) => reply([1, fn | 0x80, code]);
      const r16 = (v) => reply([1, fn, 2, (v >> 8) & 0xff, v & 0xff]);
      if (fn === 4) {
        if (reg in this.ir) return r16(this.ir[reg]);
        if (reg in this.fl) return r16(this.fl[reg]);
        return exc(2);
      }
      if (fn === 2) return reg in this.fl ? reply([1, 2, 1, this.fl[reg]]) : exc(2);
      if (fn === 3) return reg in this.hr ? r16(this.hr[reg]) : exc(2);
      if (fn === 1) return reg in this.co ? reply([1, 1, 1, this.co[reg]]) : exc(2);
      const locked = this.hr[205] !== PASSWORD;
      if (fn === 6) {
        if (!(reg in this.hr)) return exc(2);
        if (reg !== 205 && locked) return exc(4);
        this.hr[reg] = val;
        if (reg === 205) this.fl[312] = +(val === PASSWORD);
        if (reg === 605 && this.co[820]) this.ir[116] = val;
        return reply(Array.from(frame.slice(0, 6)));
      }
      if (fn === 5) {
        if (!(reg in this.co)) return exc(2);
        if (locked) return exc(4);
        const on = val === 0xff00 ? 1 : 0;
        this.co[reg] = on;
        if (reg === 407 && on) setTimeout(() => { this.co[407] = 0; this.zeroed = true; this.co[401] = 0; this.ir[118] = 0; }, 3000);
        if (reg === 408 && on) setTimeout(() => { this.co[408] = 0; this.ir[118] = 0; }, 3000);
        if (reg === 820) { if (!on) { this.co[800] = this.co[801] = 0; this.setScenario(this.scenario); } }
        if (this.co[820] && reg >= 803 && reg <= 805) this.fl[{ 803: 303, 804: 304, 805: 305 }[reg]] = on;
        return reply(Array.from(frame.slice(0, 6)));
      }
      return exc(1);
    }
    close() { this.closed = true; }
  }

  const api = { UUID, PASSWORD, FN, REG, STATUS_BITS, MB_EXC, crc16, buildFrame, replyLength, parseReply, hex, ModbusError, Bus, formatSerial, DemoDevice };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.GLD = api;
})(typeof self !== 'undefined' ? self : this);
