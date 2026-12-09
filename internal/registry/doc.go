// Package registry resolves Docker credentials without forwarding helper output.
// Helper failures retain a printable tail of stderr; helper stdout is never included in errors.
// Tag responses are limited to 8 MiB per page and 32 MiB per listing; the cache retains at most 64 MiB of tag text.
package registry
