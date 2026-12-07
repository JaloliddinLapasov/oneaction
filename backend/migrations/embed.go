// Package migrations embeds the SQL schema so the API can apply it on startup.
package migrations

import "embed"

//go:embed *.up.sql
var FS embed.FS
