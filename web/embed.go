// SPDX-License-Identifier: AGPL-3.0-only

// Package web holds the embedded frontend (HTML, JS, CSS, fonts).
package web

import "embed"

// FS contains index.html, assets/, public/ and i18n/ (message catalogs).
//
//go:embed index.html assets public i18n
var FS embed.FS
