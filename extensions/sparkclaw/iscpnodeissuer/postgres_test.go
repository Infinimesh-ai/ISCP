package iscpnodeissuer

import (
	"context"
	"encoding/hex"
	c "github.com/Infinimesh-ai/ISCP/pkg/iscp/crypto"
	"github.com/jackc/pgx/v5"
	"net/url"
	"testing"
)

// isolatedDatabase creates a database for one test on the server named by dsn
// and returns its DSN. A PostgresStore owns its database: every row is sealed
// with the store's key, and List and Read fail closed on a row they cannot
// open. A test with its own key therefore cannot use a database that other
// fixtures write to: the iscpnodeclient package leaves rows there, and every
// setup call in this package derives the same invitation row id.
func isolatedDatabase(t *testing.T, dsn string) string {
	t.Helper()
	ctx := context.Background()
	target, err := url.Parse(dsn)
	if err != nil || (target.Scheme != "postgres" && target.Scheme != "postgresql") {
		t.Fatal("test DSN must be a PostgreSQL URL")
	}
	database := "iscp_issuer_test_" + hex.EncodeToString(c.RandomBytes(8))
	statement := func(sql string) error {
		admin, err := pgx.Connect(ctx, dsn)
		if err != nil {
			return err
		}
		defer admin.Close(ctx)
		_, err = admin.Exec(ctx, sql)
		return err
	}
	if err = statement("CREATE DATABASE " + pgx.Identifier{database}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := statement("DROP DATABASE " + pgx.Identifier{database}.Sanitize() + " WITH (FORCE)"); err != nil {
			t.Error("isolated database was not removed:", err)
		}
	})
	target.Path = "/" + database
	return target.String()
}
