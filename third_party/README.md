# Third-Party Vendored Assets

All browser assets used by `cmd/strata-console` are vendored locally and embedded with `go:embed`.
No CDN or runtime network access is used.

| Package | Version | License | Source Tarball | Tarball SHA-256 | npm Integrity |
|---|---|---|---|---|---|
| `@xterm/xterm` | `6.0.0` | `MIT` | https://registry.npmjs.org/@xterm/xterm/-/xterm-6.0.0.tgz | `908e66e04af6c8dc6b00dd3b54de088e2e81e5ed866284fd6c2fb3c2d1c7a3f6` | `sha512-TQwDdQGtwwDt+2cgKDLn0IRaSxYu1tSUjgKarSDkUM0ZNiSRXFpjxEsvc/Zgc5kq5omJ+V0a8/kIM2WD3sMOYg==` |
| `@xterm/addon-fit` | `0.11.0` | `MIT` | https://registry.npmjs.org/@xterm/addon-fit/-/addon-fit-0.11.0.tgz | `26003b4517a132b64e4ff228fd88a5fda3fff5e606c76093f6dcff772e9ecec0` | `sha512-jYcgT6xtVYhnhgxh3QgYDnnNMYTcf8ElbxxFzX0IZo+vabQqSPAjC3c1wJrKB5E19VwQei89QCiZZP86DCPF7g==` |

Local file SHA-256 checksums are recorded in [checksums.sha256](checksums.sha256) and verified automatically by `go test ./cmd/strata-console/...`.
License texts are stored in [xterm.LICENSE](xterm.LICENSE) and [xterm-addon-fit.LICENSE](xterm-addon-fit.LICENSE).
