package main

import _ "embed"

// App icon (ICO with 16-256px PNG entries), used as favicon and Windows window/tray icon.
//
//go:embed web/icon.ico
var appIcon []byte

// QR code generator (MIT, qrcode-generator by Kazuhiko Arase), served for offline client-side QR rendering.
//
//go:embed web/qrcode.js
var qrJS []byte
