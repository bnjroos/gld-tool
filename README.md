# GLD Small BLE Tool (unofficial)

A Progressive Web App that replaces the RILEVA TE app for GLD Small gas detectors (GDSB*/GDSR*), using Web Bluetooth.

It shows the live reading, LEDs, fault diagnosis, settings, zero/span calibration, relay/LED/analog-output tests, a raw Modbus console and a frame log.

Not affiliated with or endorsed by Carel. The protocol was taken from RILEVA TE 1.2.1 (`gasdetector.configurationtool.carel`).

## Where it runs

Web Bluetooth only works on a page served over **HTTPS** (or `localhost`) and opened as a normal page, not inside an iframe.

- Android: Chrome or Edge.
- Windows, macOS, ChromeOS: Chrome or Edge, on a laptop with Bluetooth.
- iPhone/iPad: Safari has no Web Bluetooth. Use the **Bluefy** browser.

## Hosting (pick one)

All the files are static; no server code is needed.

1. **GitHub Pages**
   - Create a repository and upload every file from this folder.
   - In Settings → Pages, deploy from the `main` branch, root folder.
   - Open `https://<user>.github.io/<repo>/`.
2. **Cloudflare Pages / Netlify**: drag and drop this folder into the dashboard.
3. **Your own server behind Cloudflare Tunnel** (or any HTTPS reverse proxy): serve this folder as static files, for example with `python3 -m http.server 8080`, and point the tunnel at it.

On the phone, open the URL in Chrome, then choose ⋮ → **Install app** (or **Add to Home screen**). After the first load it also works offline.

When you change any file, bump `VERSION` in `sw.js` so phones pick up the update.

## Using it

1. Hold the magnet in the GLD's slot for 5 s. The green LED flashes fast when Bluetooth mode is on.
2. Tap **Connect detector** and pick the device. The list only shows devices advertising service `0xA002`.
3. The app unlocks technician access (password 2222) and reads everything. It then polls about once a second.
4. While Bluetooth mode is on, the detector suppresses its alarms. Turn it off with the magnet when you're done, or wait 20 minutes of inactivity.

**Demo** runs a simulated detector, with scenarios for sensor fault, normal, drifted zero and leak. Use it to try the UI without hardware.

## Protocol (as reverse-engineered)

| Item | Value |
|---|---|
| GATT service | `0000a002-0000-1000-8000-00805f9b34fb` |
| Write characteristic | `0000c304-…` (app writes with response, 20-byte chunks) |
| Notify characteristic | `0000c306-…` (one reply frame per notification) |
| Framing | Modbus RTU, slave address 1, CRC-16/MODBUS appended low byte first |
| Functions | 01/02/03/04 reads (quantity always 1), 05 write coil (ON = `FF00`), 06 write register |
| Unlock | write 2222 to holding register 205, about 2 s after connecting; valid for 15 min |
| Addressing | register numbers exactly as in the manual (no −1 offset), big-endian values |

Registers used beyond the manual's table:

- 109–112: detector serial
- 506–509: sensor serial
- 503: temperature (unconfirmed)
- 600–603: Modbus address, baud, parity (ASCII `N`/`E`/`O`), stop bits
- 605: analog output test value
- 800/801: warning and alarm relay test
- 803/804/805: red/green/yellow LED test
- 820: test mode

Example frames:

```
read concentration   01 04 00 65 00 01 21 d5
unlock (2222)        01 06 00 cd 08 ae 9e 49
zero calibration     01 05 01 97 ff 00 3c 2a
```

## Things to verify on real hardware

These were built from the app's code and the manual, then tested only against the simulator.

- **Status flags 300–312**: the manual lists them under function 04. The tool tries 04 first and falls back to 02 if the detector refuses. The Info tab shows which one worked.
- **Serial number formatting** follows the app's two formats. The raw register values are shown beside it.
- **Firmware/hardware version** is shown as raw hex, because the app's exact formatting wasn't recoverable.

If something behaves oddly, open the **Log** tab, tick "include polling traffic", reproduce it, and copy the log.
