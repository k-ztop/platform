// Package db is the common database connection module for Go components
// (decision D23: database/sql + pgx, pool, TLS, retry, schema version check).
// Go components write runtime tables only (events, audit); the metadata DB is
// read by the Java management server only (boundary rule B3).
//
// Not implemented yet. pgx (MIT) is added when the first component needs it.
package db
